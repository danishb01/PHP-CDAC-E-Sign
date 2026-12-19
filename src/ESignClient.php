<?php

namespace UniversalESign;

class ESignClient
{
    public function __construct(
        private readonly ESignConfig $config,
        private readonly XmlSigner $xmlSigner = new XmlSigner(),
        private readonly PdfHashEmbedder $pdfEmbedder = new PdfHashEmbedder(),
    ) {}

    public function generateTxnId(?string $sequence = null): string
    {
        $seq = $sequence !== null
            ? str_pad(substr(preg_replace('/\D/', '', $sequence) ?: '1', -6), 6, '0', STR_PAD_LEFT)
            : str_pad((string) random_int(1, 999999), 6, '0', STR_PAD_LEFT);

        $prefix = rtrim($this->config->txnPrefix, '-');

        return "{$prefix}-" . date('Ymd') . '-' . date('His') . "-{$seq}";
    }

    /**
     * Prepare PDF ByteRange hash and build signed eSign 2.1 request XML + HTML form fields.
     *
     * @param  array{txn?:string,docInfo?:string,name?:string,reason?:string,location?:string,rect?:array{0:int,1:int,2:int,3:int},username?:string}  $options
     * @return array{txn:string,hash:string,xml:string,gatewayUrl:string,formFields:array<string,string>}
     */
    public function initiate(string $inputPdfPath, string $preparedPdfPath, array $options = []): array
    {
        $txn = $options['txn'] ?? $this->generateTxnId();
        $hash = $this->pdfEmbedder->prepare($inputPdfPath, $preparedPdfPath, $options);
        $ts = date('Y-m-d\TH:i:s');
        $docInfo = htmlspecialchars(substr((string) ($options['docInfo'] ?? 'Certificate'), 0, 50), ENT_XML1);

        $responseBase = rtrim($this->config->responseBaseUrl, '?&');
        $separator = str_contains($responseBase, '?') ? '&' : '?';
        $responseUrl = htmlspecialchars($responseBase . $separator . 'rs=' . $this->config->clientRequestUrl, ENT_XML1);
        $aspAttr = $this->config->aspId !== '' ? 'aspId="' . htmlspecialchars($this->config->aspId, ENT_XML1) . '" ' : '';

        $rawXml = '<?xml version="1.0" encoding="UTF-8"?>'
            . '<Esign AuthMode="' . htmlspecialchars($this->config->authMode, ENT_XML1) . '" '
            . 'ver="2.1" sc="Y" ts="' . $ts . '" txn="' . htmlspecialchars($txn, ENT_XML1) . '" '
            . 'ekycId="" ekycIdType="A" '
            . $aspAttr
            . 'responseSigType="' . htmlspecialchars($this->config->responseSigType, ENT_XML1) . '" '
            . 'responseUrl="' . $responseUrl . '">'
            . '<Docs><InputHash id="1" hashAlgorithm="SHA256" docInfo="' . $docInfo . '">' . $hash . '</InputHash></Docs>'
            . '</Esign>';

        $signedXml = $this->xmlSigner->signXml($rawXml, $this->config->p12Path, $this->config->p12Password);
        $username = substr((string) ($options['username'] ?? $txn), 0, 30);

        return [
            'txn' => $txn,
            'hash' => $hash,
            'xml' => $signedXml,
            'gatewayUrl' => $this->config->gatewayUrl,
            'formFields' => [
                'xml' => $signedXml,
                'username' => $username,
                'clientrequestURL' => $this->config->clientRequestUrl,
                'Content-Type' => 'Application/xml',
            ],
        ];
    }

    /**
     * Verify eSign response XML and embed the PKCS#7 DocSignature into the prepared PDF.
     *
     * @return array{status:string,txn:string,resCode:string,errCode:string,errMsg:string,userCertBase64:string,finalPdfPath:string}
     */
    public function complete(string $responXml, string $preparedPdfPath, string $finalPdfPath): array
    {
        if (! $this->xmlSigner->verifyXml($responXml, $this->config->espPublicCertPath)) {
            throw new ESignException('eSign response XML signature verification failed.');
        }

        $parsed = $this->xmlSigner->parseResponse($responXml);
        if ($parsed['status'] !== '1' || $parsed['docSignatureBase64'] === '') {
            $err = trim($parsed['errCode'] . ' ' . $parsed['errMsg']) ?: 'eSign signing failed or was cancelled.';
            throw new ESignException($err);
        }

        $this->pdfEmbedder->embedSignature($preparedPdfPath, $finalPdfPath, $parsed['docSignatureBase64']);

        return [
            'status' => $parsed['status'],
            'txn' => $parsed['txn'],
            'resCode' => $parsed['resCode'],
            'errCode' => $parsed['errCode'],
            'errMsg' => $parsed['errMsg'],
            'userCertBase64' => $parsed['userCertBase64'],
            'finalPdfPath' => $finalPdfPath,
        ];
    }
}
