<?php

namespace UniversalESign\Laravel;

use Illuminate\Support\ServiceProvider;
use UniversalESign\ESignClient;
use UniversalESign\ESignConfig;

class ESignServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/esign.php', 'esign');

        $this->app->bind(ESignConfig::class, function ($app) {
            $cfg = $app['config']->get('esign', []);

            return new ESignConfig(
                txnPrefix: (string) ($cfg['txn_prefix'] ?? '999-APP'),
                p12Path: (string) ($cfg['p12_path'] ?? ''),
                p12Password: (string) ($cfg['p12_password'] ?? ''),
                gatewayUrl: (string) ($cfg['gateway_url'] ?? ''),
                responseBaseUrl: (string) ($cfg['response_base_url'] ?? ''),
                clientRequestUrl: (string) ($cfg['client_request_url'] ?? ''),
                espPublicCertPath: ! empty($cfg['esp_public_cert_path']) ? (string) $cfg['esp_public_cert_path'] : null,
                authMode: (string) ($cfg['auth_mode'] ?? '1'),
            );
        });

        $this->app->bind(ESignClient::class, function ($app) {
            return new ESignClient($app->make(ESignConfig::class));
        });
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../../config/esign.php' => config_path('esign.php'),
            ], 'esign-config');
        }
    }
}
