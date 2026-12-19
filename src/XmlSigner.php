<?php

namespace UniversalESign;

use DOMDocument;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

class XmlSigner
{
    public function signXml(string $xml, string $p12Path, string $p12Password): string
    {
        if (! is_file($p12Path)) {
            throw new ESignException("ASP signing certificate not found at: {$p12Path}");
        }

        $p12Bytes = file_get_contents($p12Path);
        if ($p12Bytes === false) {
            throw new ESignException("Unable to read PKCS#12 file: {$p12Path}");
        }

        $certs = [];
        if (! openssl_pkcs12_read($p12Bytes, $certs, $p12Password)) {
            throw new ESignException('Failed to open PKCS#12 certificate. Check password.');
        }

        $doc = new DOMDocument('1.0', 'UTF-8');
        $doc->preserveWhiteSpace = false;
        $doc->formatOutput = false;
        if (! @$doc->loadXML($xml)) {
            throw new ESignException('Invalid XML passed to XmlSigner::signXml().');
        }

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference(
            $doc,
            XMLSecurityDSig::SHA256,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature'],
            ['force_uri' => true]
        );

        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
        $key->loadKey($certs['pkey']);
        $dsig->sign($key);
        $dsig->add509Cert($certs['cert']);
        $dsig->appendSignature($doc->documentElement);

        $signed = $doc->saveXML();
        if ($signed === false) {
            throw new ESignException('Failed to serialize signed eSign XML.');
        }

        return $signed;
    }

    public function verifyXml(string $xml, ?string $espPublicCertPath = null): bool
    {
        if (! $espPublicCertPath || ! is_file($espPublicCertPath)) {
            return true;
        }

        $doc = new DOMDocument();
        if (! @$doc->loadXML($xml)) {
            return false;
        }

        $dsig = new XMLSecurityDSig();
        $sigNode = $dsig->locateSignature($doc);
        if (! $sigNode) {
            return false;
        }

        $dsig->canonicalizeSignedInfo();
        if (! $dsig->validateReference()) {
            return false;
        }

        $key = $dsig->locateKey();
        if (! $key) {
            return false;
        }

        $certPem = file_get_contents($espPublicCertPath);
        if ($certPem === false) {
            return false;
        }

        $key->loadKey($certPem, false, true);

        return $dsig->verify($key) === 1;
    }

    /**
     * @return array{status:string,ts:string,txn:string,resCode:string,errCode:string,errMsg:string,userCertBase64:string,docSignatureBase64:string}
     */
    public function parseResponse(string $responXml): array
    {
        $doc = new DOMDocument();
        if (! @$doc->loadXML($responXml)) {
            throw new ESignException('Invalid XML received in eSign response.');
        }

        $root = $doc->documentElement;
        if (! $root || $root->nodeName !== 'EsignResp') {
            throw new ESignException('Unexpected root element in eSign response.');
        }

        $userCertNodes = $doc->getElementsByTagName('UserX509Certificate');
        $docSigNodes = $doc->getElementsByTagName('DocSignature');

        return [
            'status' => (string) $root->getAttribute('status'),
            'ts' => (string) $root->getAttribute('ts'),
            'txn' => (string) $root->getAttribute('txn'),
            'resCode' => (string) $root->getAttribute('resCode'),
            'errCode' => (string) $root->getAttribute('errCode'),
            'errMsg' => (string) $root->getAttribute('errMsg'),
            'userCertBase64' => $userCertNodes->length > 0 ? trim($userCertNodes->item(0)->textContent) : '',
            'docSignatureBase64' => $docSigNodes->length > 0 ? trim($docSigNodes->item(0)->textContent) : '',
        ];
    }
}
