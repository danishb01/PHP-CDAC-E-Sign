<?php

namespace UniversalESign;

class ESignConfig
{
    public function __construct(
        public readonly string $txnPrefix,
        public readonly string $p12Path,
        public readonly string $p12Password,
        public readonly string $gatewayUrl,
        public readonly string $responseBaseUrl,
        public readonly string $clientRequestUrl,
        public readonly ?string $espPublicCertPath = null,
        public readonly string $authMode = '1',
        public readonly string $responseSigType = 'pkcs7',
        public readonly string $aspId = '',
    ) {}

    public function isConfigured(): bool
    {
        return $this->p12Path !== ''
            && is_file($this->p12Path)
            && $this->gatewayUrl !== ''
            && $this->clientRequestUrl !== '';
    }
}
