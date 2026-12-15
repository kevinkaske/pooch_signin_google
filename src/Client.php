<?php
declare(strict_types=1);

namespace PoochSigninGoogle;

use Firebase\JWT\JWT;
use PoochHttp;
use RuntimeException;
use SensitiveParameter;

/**
 * Sign in with Google: OpenID Connect's authorization code flow, with PKCE. start() makes the
 * address to send the person to, and finish() turns the code they come back with into the
 * verified claims of their ID token.
 */
final class Client
{
	public const AUTHORIZE_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
	public const TOKEN_URL = 'https://oauth2.googleapis.com/token';

	private const ISSUERS = ['https://accounts.google.com', 'accounts.google.com'];
	// Seconds that Google's clock and ours may differ by
	private const LEEWAY = 60;

	public function __construct(
		private string $clientId,
		#[SensitiveParameter] private string $clientSecret,
		private string $redirectUri,
		private Keys $keys,
		private ?string $hd = null,
	) {
		if ($clientId === '' || $clientSecret === '') {
			throw new RuntimeException('set client_id and client_secret in $config[\'google\']');
		}
	}

	/**
	 * Keep state, nonce and verifier in the session until the person is back, and use them once.
	 *
	 * @param int|null $maxAuthAge ask Google to say when the person last signed in to it
	 * @return array{url:string,state:string,nonce:string,verifier:string}
	 */
	public function start(?int $maxAuthAge = null): array
	{
		$flow = ['state' => self::random(), 'nonce' => self::random(), 'verifier' => self::random()];
		$params = [
			'response_type' => 'code',
			'client_id' => $this->clientId,
			'redirect_uri' => $this->redirectUri,
			'scope' => 'openid email profile',
			'state' => $flow['state'],
			'nonce' => $flow['nonce'],
			'code_challenge' => self::base64Url(hash('sha256', $flow['verifier'], true)),
			'code_challenge_method' => 'S256',
			// Always ask which account, rather than quietly using the one signed in to this browser
			'prompt' => 'select_account',
		];
		if ($this->hd !== null) {
			$params['hd'] = $this->hd; // only a hint: verify() checks the claim
		}
		if ($maxAuthAge !== null) {
			$params['max_age'] = (string) $maxAuthAge;
			$params['claims'] = '{"id_token":{"auth_time":{"essential":true}}}';
		}
		return ['url' => self::AUTHORIZE_URL.'?'.http_build_query($params, '', '&', PHP_QUERY_RFC3986)] + $flow;
	}

	/** @return array<string,mixed> the verified claims */
	public function finish(#[SensitiveParameter] string $code, #[SensitiveParameter] string $verifier, string $nonce, ?int $maxAuthAge = null): array
	{
		if ($code === '' || $verifier === '' || $nonce === '') {
			throw new RuntimeException('the code, code_verifier or nonce is missing');
		}
		$response = PoochHttp::post(self::TOKEN_URL, [
			'form' => [
				'grant_type' => 'authorization_code',
				'code' => $code,
				'client_id' => $this->clientId,
				'client_secret' => $this->clientSecret,
				'redirect_uri' => $this->redirectUri,
				'code_verifier' => $verifier,
			],
			'headers' => ['Accept' => 'application/json'],
			'https_only' => true,
			'timeout' => 15,
			'max_bytes' => 262144,
		]);
		$answer = $response->json();
		if (!$response->ok()) {
			// Only Google's short error code, such as invalid_client: never the rest of the answer
			$error = is_array($answer) && is_string($answer['error'] ?? null) && preg_match('/^[a-z_]{1,40}$/D', $answer['error']) ? ', '.$answer['error'] : '';
			throw new RuntimeException('Google refused the code (HTTP '.$response->status.$error.')');
		}
		if (!is_array($answer) || !is_string($answer['id_token'] ?? null)) {
			throw new RuntimeException('Google\'s answer has no ID token');
		}
		return $this->verify($answer['id_token'], $nonce, $maxAuthAge);
	}

	/** @return array<string,mixed> the token's claims, once every check has passed */
	public function verify(#[SensitiveParameter] string $idToken, string $nonce, ?int $maxAuthAge = null): array
	{
		$header = json_decode((string) base64_decode(strtr(explode('.', $idToken)[0], '-_', '+/')), true);
		if (!is_array($header) || ($header['alg'] ?? null) !== 'RS256') {
			throw new RuntimeException('the ID token isn\'t signed with RS256');
		}
		if (!is_string($header['kid'] ?? null) || isset($header['crit'])) {
			throw new RuntimeException('the ID token\'s header isn\'t one we can check');
		}
		$claims = self::decode($idToken, $this->keys->find($header['kid']));

		$now = time();
		if (!in_array($claims['iss'] ?? null, self::ISSUERS, true)) {
			throw new RuntimeException('the ID token has the wrong issuer');
		}
		if (($claims['aud'] ?? null) !== $this->clientId || ($claims['azp'] ?? $this->clientId) !== $this->clientId) {
			throw new RuntimeException('the ID token is for another app');
		}
		// decode() only checks these when they're there
		if (!is_int($claims['exp'] ?? null) || $claims['exp'] <= $now - self::LEEWAY) {
			throw new RuntimeException('the ID token has expired');
		}
		if (!is_int($claims['iat'] ?? null) || $claims['iat'] > $now + self::LEEWAY) {
			throw new RuntimeException('the ID token has the wrong issue time');
		}
		if ($nonce === '' || !is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])) {
			throw new RuntimeException('the ID token has the wrong nonce');
		}
		if (!is_string($claims['sub'] ?? null) || !preg_match('/^[\x21-\x7e]{1,255}$/D', $claims['sub'])) {
			throw new RuntimeException('the ID token has no account id');
		}
		// The hd claim, never the email's domain: anyone can have a Google account with an address elsewhere
		if ($this->hd !== null && (!is_string($claims['hd'] ?? null) || strtolower($claims['hd']) !== $this->hd)) {
			throw new SignInRefused('Choose your '.$this->hd.' Google account to sign in.');
		}
		if ($maxAuthAge !== null) {
			if (!is_int($claims['auth_time'] ?? null)) {
				throw new RuntimeException('the ID token has no auth_time: turn on "Session age claims" in Google Cloud Console, or set max_auth_age to null');
			}
			if ($claims['auth_time'] < $now - $maxAuthAge - self::LEEWAY) {
				throw new SignInRefused('It\'s been a while since you signed in to Google. Sign out of Google and back in, then try again.');
			}
		}
		return $claims;
	}

	/**
	 * Whether Google vouches that the person has this address now: a Gmail address, or one at the
	 * Workspace domain that manages the account. For any other, the email_verified claim only says
	 * they had it once, and it may be someone else's by now.
	 *
	 * @param array<string,mixed> $claims from finish() or verify()
	 */
	public static function emailVerified(array $claims): bool
	{
		$email = $claims['email'] ?? null;
		if (($claims['email_verified'] ?? null) !== true || !is_string($email) || !preg_match('/^[^@\s]+@([^@\s]+)$/D', $email, $m)) {
			return false;
		}
		$domain = strtolower($m[1]);
		return in_array($domain, ['gmail.com', 'googlemail.com'], true)
			|| (is_string($claims['hd'] ?? null) && strtolower($claims['hd']) === $domain);
	}

	/** Checks the signature, and the times the token has */
	private static function decode(#[SensitiveParameter] string $idToken, \Firebase\JWT\Key $key): array
	{
		// The leeway is shared with anything else in the app that uses the library: put it back
		$leeway = JWT::$leeway;
		JWT::$leeway = self::LEEWAY;
		try {
			return (array) JWT::decode($idToken, $key);
		} finally {
			JWT::$leeway = $leeway;
		}
	}

	private static function random(): string
	{
		return self::base64Url(random_bytes(32));
	}

	private static function base64Url(string $bytes): string
	{
		return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
	}
}
