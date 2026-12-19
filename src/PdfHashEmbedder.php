<?php

namespace UniversalESign;

class PdfHashEmbedder
{
    private const CONTENTS_HEX_LEN = 16384; // 8192 bytes * 2 hex chars

    /**
     * Append an incremental PDF signature placeholder and return the SHA-256 hex hash of the ByteRange.
     *
     * @param  array{name?:string,reason?:string,location?:string,rect?:array{0:int,1:int,2:int,3:int}}  $options
     */
    public function prepare(string $inputPdfPath, string $preparedPdfPath, array $options = []): string
    {
        $pdf = file_get_contents($inputPdfPath);
        if ($pdf === false || $pdf === '') {
            throw new ESignException("Unable to read input PDF: {$inputPdfPath}");
        }

        if (! preg_match('/startxref\s+(\d+)\s+%%EOF/s', $pdf, $xrefMatch)) {
            throw new ESignException('Invalid PDF structure: startxref not found.');
        }
        $prevStartXref = (int) $xrefMatch[1];

        if (! preg_match('/\/Size\s+(\d+)/', $pdf, $sizeMatch)) {
            throw new ESignException('Invalid PDF trailer: /Size not found.');
        }
        $size = (int) $sizeMatch[1];

        if (! preg_match('/\/Root\s+(\d+)\s+0\s+R/', $pdf, $rootMatch)) {
            throw new ESignException('Invalid PDF trailer: /Root not found.');
        }
        $rootObjId = (int) $rootMatch[1];

        $pageObjId = $this->findFirstPageObjectId($pdf);
        $catalogBody = $this->extractObjectDict($pdf, $rootObjId);
        $pageBody = $this->extractObjectDict($pdf, $pageObjId);

        $sigObjId = $size;
        $annotObjId = $size + 1;
        $newSize = $size + 2;

        $signerName = $this->escapePdfString((string) ($options['name'] ?? 'Authorized Signatory'));
        $reason = $this->escapePdfString((string) ($options['reason'] ?? 'Official Digital Signature'));
        $location = $this->escapePdfString((string) ($options['location'] ?? 'India'));
        $rect = $options['rect'] ?? [380, 40, 560, 100];
        $rectStr = sprintf('%d %d %d %d', $rect[0], $rect[1], $rect[2], $rect[3]);
        $signDate = date("YmdHis") . "+05'30'";

        $byteRangePlaceholder = '/ByteRange [0 0000000000 0000000000 0000000000]';
        $zeros = str_repeat('0', self::CONTENTS_HEX_LEN);

        $append = "\n";

        $sigOffset = strlen($pdf) + strlen($append);
        $sigObj = "{$sigObjId} 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached "
            . "{$byteRangePlaceholder} /Contents <{$zeros}> "
            . "/Name ({$signerName}) /Reason ({$reason}) /Location ({$location}) /M (D:{$signDate}) >>\nendobj\n";
        $append .= $sigObj;

        $annotOffset = strlen($pdf) + strlen($append);
        $annotObj = "{$annotObjId} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /F 132 "
            . "/Rect [{$rectStr}] /P {$pageObjId} 0 R /V {$sigObjId} 0 R >>\nendobj\n";
        $append .= $annotObj;

        $pageOffset = strlen($pdf) + strlen($append);
        $updatedPageBody = $this->injectAnnotsIntoPage($pageBody, $annotObjId);
        $append .= "{$pageObjId} 0 obj\n{$updatedPageBody}\nendobj\n";

        $rootOffset = strlen($pdf) + strlen($append);
        $updatedCatalogBody = $this->injectAcroFormIntoCatalog($catalogBody, $annotObjId);
        $append .= "{$rootObjId} 0 obj\n{$updatedCatalogBody}\nendobj\n";

        $xrefOffset = strlen($pdf) + strlen($append);
        $entries = [
            $rootObjId => $rootOffset,
            $pageObjId => $pageOffset,
            $sigObjId => $sigOffset,
            $annotObjId => $annotOffset,
        ];
        ksort($entries);

        $xref = "xref\n";
        foreach ($entries as $objId => $offset) {
            $xref .= sprintf("%d 1\n%010d 00000 n \n", $objId, $offset);
        }

        $trailer = "trailer\n<< /Size {$newSize} /Root {$rootObjId} 0 R /Prev {$prevStartXref} >>\n"
            . "startxref\n{$xrefOffset}\n%%EOF\n";

        $fullPdf = $pdf . $append . $xref . $trailer;

        $contentsMarker = '/Contents <';
        $markerPos = strpos($fullPdf, $contentsMarker, $sigOffset);
        if ($markerPos === false) {
            throw new ESignException('Failed to locate /Contents placeholder in prepared PDF.');
        }

        $openBracketPos = $markerPos + strlen('/Contents ');
        $closeBracketPos = $openBracketPos + 1 + self::CONTENTS_HEX_LEN; // points to '>'
        $afterClosePos = $closeBracketPos + 1;
        $tailLen = strlen($fullPdf) - $afterClosePos;

        $realByteRange = sprintf('/ByteRange [0 %010d %010d %010d]', $openBracketPos, $afterClosePos, $tailLen);
        if (strlen($realByteRange) !== strlen($byteRangePlaceholder)) {
            throw new ESignException('ByteRange length mismatch.');
        }

        $brPos = strpos($fullPdf, $byteRangePlaceholder, $sigOffset);
        $fullPdf = substr_replace($fullPdf, $realByteRange, $brPos, strlen($byteRangePlaceholder));

        $dir = dirname($preparedPdfPath);
        if (! is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        file_put_contents($preparedPdfPath, $fullPdf);

        $hashData = substr($fullPdf, 0, $openBracketPos) . substr($fullPdf, $afterClosePos);

        return hash('sha256', $hashData);
    }

    public function embedSignature(string $preparedPdfPath, string $finalPdfPath, string $base64Pkcs7): void
    {
        $pdf = file_get_contents($preparedPdfPath);
        if ($pdf === false) {
            throw new ESignException("Prepared PDF not found: {$preparedPdfPath}");
        }

        $der = base64_decode($base64Pkcs7, true);
        if ($der === false || $der === '') {
            throw new ESignException('Invalid base64 PKCS#7 signature.');
        }

        $hexSig = bin2hex($der);
        if (strlen($hexSig) > self::CONTENTS_HEX_LEN) {
            throw new ESignException('PKCS#7 signature exceeds reserved PDF /Contents buffer.');
        }

        if (! preg_match_all('/\/ByteRange\s*\[\s*0\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/', $pdf, $matches, PREG_SET_ORDER)) {
            throw new ESignException('ByteRange not found in prepared PDF.');
        }

        $last = end($matches);
        $openBracketPos = (int) $last[1];
        $afterClosePos = (int) $last[2];
        $hexLen = $afterClosePos - $openBracketPos - 2;

        $paddedHex = str_pad($hexSig, $hexLen, '0');
        $signedPdf = substr_replace($pdf, $paddedHex, $openBracketPos + 1, $hexLen);

        $dir = dirname($finalPdfPath);
        if (! is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        file_put_contents($finalPdfPath, $signedPdf);
    }

    private function findFirstPageObjectId(string $pdf): int
    {
        if (preg_match('/(\d+)\s+0\s+obj\s*<<[^>]*\/Type\s*\/Page\b(?!s)/s', $pdf, $m)) {
            return (int) $m[1];
        }

        throw new ESignException('Could not locate a /Type /Page object in PDF.');
    }

    private function extractObjectDict(string $pdf, int $objId): string
    {
        if (! preg_match('/\b' . $objId . '\s+0\s+obj\s*(<<.*?>>)\s*endobj/s', $pdf, $m)) {
            throw new ESignException("Could not extract dictionary for PDF object {$objId}.");
        }

        return trim($m[1]);
    }

    private function injectAnnotsIntoPage(string $pageDict, int $annotObjId): string
    {
        if (preg_match('/\/Annots\s*\[([^\]]*)\]/', $pageDict)) {
            return preg_replace('/\/Annots\s*\[([^\]]*)\]/', "/Annots [$1 {$annotObjId} 0 R]", $pageDict, 1) ?? $pageDict;
        }

        return substr($pageDict, 0, -2) . " /Annots [{$annotObjId} 0 R] >>";
    }

    private function injectAcroFormIntoCatalog(string $catalogDict, int $annotObjId): string
    {
        $clean = preg_replace('/\/AcroForm\s*<<.*?>>/s', '', $catalogDict) ?? $catalogDict;

        return substr(trim($clean), 0, -2) . " /AcroForm << /Fields [{$annotObjId} 0 R] /SigFlags 3 >> >>";
    }

    private function escapePdfString(string $str): string
    {
        return str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $str);
    }
}
