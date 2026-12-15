<?php
declare(strict_types=1);

namespace PoochSigninGoogle\Tests;

use Firebase\JWT\JWT;
use OpenSSLAsymmetricKey;
use PoochHttp;
use PoochSigninGoogle\Client;
use PoochSigninGoogle\Keys;
use RuntimeException;

/**
 * Answers PoochHttp in Google's place, with keys made here. Like Google, it only gives a token
 * for a code it handed out, once, with the client's secret and the verifier that matches.
 */
final class FakeGoogle
{
	public const CLIENT_ID = 'client-1.apps.googleusercontent.com';
	public const SECRET = 'the-client-secret';

	/** @var array<string,OpenSSLAsymmetricKey> what Google publishes */
	public array $keys = [];
	/** @var array<string,string> headers on the keys */
	public array $keyHeaders = ['Cache-Control' => 'public, max-age=22858, must-revalidate'];
	/** Claims to change (null to leave out) in the tokens it gives */
	public array $claims = [];
	/** An answer to give instead of a token: array($status, $body) */
	public ?array $tokenAnswer = null;
	public int $keyRequests = 0;
	public int $tokenRequests = 0;
	private array $codes = [];

	public function __construct()
	{
		$this->keys['k1'] = self::key();
		PoochHttp::fake($this->answer(...));
	}

	public static function key(): OpenSSLAsymmetricKey
	{
		return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
	}

	public static function pem(OpenSSLAsymmetricKey $key): string
	{
		openssl_pkey_export($key, $pem);
		return $pem;
	}

	public static function publicPem(OpenSSLAsymmetricKey $key): string
	{
		return openssl_pkey_get_details($key)['key'];
	}

	public static function base64Url(string $bytes): string
	{
		return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
	}

	/** Someone signs in on the page at $url: the parameters they come back with */
	public function signIn(string $url): array
	{
		parse_str((string) parse_url($url, PHP_URL_QUERY), $asked);
		$code = '4/'.bin2hex(random_bytes(8));
		$this->codes[$code] = $asked;
		return ['state' => $asked['state'], 'code' => $code, 'iss' => 'https://accounts.google.com'];
	}

	/** A good token, apart from $changes (null leaves a claim out) */
	public function token(string $nonce, array $changes = [], string $kid = 'k1', ?OpenSSLAsymmetricKey $signer = null): string
	{
		$claims = array_merge([
			'iss' => 'https://accounts.google.com',
			'azp' => self::CLIENT_ID,
			'aud' => self::CLIENT_ID,
			'sub' => '110169484474386276334',
			'email' => 'pat@example.com',
			'email_verified' => true,
			'name' => 'Pat Smith',
			'nonce' => $nonce,
			'iat' => time(),
			'exp' => time() + 3600,
		], $changes);
		return JWT::encode(array_filter($claims, fn ($v) => $v !== null), self::pem($signer ?? $this->keys[$kid]), 'RS256', $kid);
	}

	private function answer(array $request): array
	{
		if ($request['url'] === Keys::URL) {
			$this->keyRequests++;
			$keys = [];
			foreach ($this->keys as $kid => $key) {
				$rsa = openssl_pkey_get_details($key)['rsa'];
				$keys[] = ['kty' => 'RSA', 'alg' => 'RS256', 'use' => 'sig', 'kid' => $kid, 'n' => self::base64Url($rsa['n']), 'e' => self::base64Url($rsa['e'])];
			}
			return [200, json_encode(['keys' => $keys]), $this->keyHeaders];
		}
		if ($request['url'] !== Client::TOKEN_URL) {
			throw new RuntimeException('Unexpected request to '.$request['url']);
		}
		$this->tokenRequests++;
		if ($this->tokenAnswer !== null) {
			return $this->tokenAnswer;
		}
		parse_str((string) $request['body'], $form);
		$asked = $this->codes[$form['code'] ?? ''] ?? null;
		unset($this->codes[$form['code'] ?? '']);
		if (($form['client_id'] ?? '') !== self::CLIENT_ID || ($form['client_secret'] ?? '') !== self::SECRET) {
			return [401, '{"error":"invalid_client"}'];
		}
		if ($asked === null || $request['method'] !== 'POST' || $form['grant_type'] !== 'authorization_code' || $form['redirect_uri'] !== $asked['redirect_uri']
			|| self::base64Url(hash('sha256', $form['code_verifier'] ?? '', true)) !== $asked['code_challenge']) {
			return [400, '{"error":"invalid_grant","error_description":"Bad Request"}'];
		}
		return [200, json_encode(['access_token' => 'unused', 'token_type' => 'Bearer', 'id_token' => $this->token($asked['nonce'], $this->claims)])];
	}
}
