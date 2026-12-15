<?php
declare(strict_types=1);

namespace PoochSigninGoogle;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use PoochHttp;
use RuntimeException;

/**
 * Google's public keys, which its ID tokens are signed with. They're kept in a file between
 * requests for as long as Google says (an hour at most), and fetched early when a token names
 * a key we don't have, since Google may have just added one.
 */
final class Keys
{
	public const URL = 'https://www.googleapis.com/oauth2/v3/certs';

	private const LONGEST = 3600;
	// An unknown key fetches them again, but no more often than this many seconds
	private const REFETCH_AFTER = 60;

	private string $file;
	private ?int $processUser = null;

	public function __construct(string $cacheDir)
	{
		$this->file = rtrim($cacheDir, '/').'/pooch-signin-google-keys.json';
	}

	/** The key with this id, for RS256 only */
	public function find(string $kid): Key
	{
		$cached = $this->read();
		if ($cached !== null && $cached['expires'] > time()) {
			$key = self::pick($cached['keys'], $kid);
			if ($key !== null) {
				return $key;
			}
			if ($cached['fetched'] > time() - self::REFETCH_AFTER) {
				throw new RuntimeException('the ID token is signed with an unknown key');
			}
		}
		return self::pick($this->fetch(), $kid) ?? throw new RuntimeException('the ID token is signed with an unknown key');
	}

	private static function pick(array $keys, string $kid): ?Key
	{
		foreach ($keys as $jwk) {
			if (is_array($jwk) && ($jwk['kid'] ?? null) === $kid && ($jwk['kty'] ?? null) === 'RSA'
				&& ($jwk['alg'] ?? 'RS256') === 'RS256' && ($jwk['use'] ?? 'sig') === 'sig') {
				return JWK::parseKey($jwk, 'RS256');
			}
		}
		return null;
	}

	/** @return list<mixed> */
	private function fetch(): array
	{
		$response = PoochHttp::get(self::URL, ['https_only' => true, 'timeout' => 10, 'max_bytes' => 262144]);
		$keys = $response->ok() ? ($response->json()['keys'] ?? null) : null;
		if (!is_array($keys) || $keys === []) {
			throw new RuntimeException('could not load Google\'s keys (HTTP '.$response->status.')');
		}
		$lifetime = preg_match('/(?:^|[\s,])max-age=(\d{1,9})/i', (string) $response->header('cache-control'), $m) === 1
			? (int) $m[1] - (int) $response->header('age') : self::LONGEST;
		$this->write(['fetched' => time(), 'expires' => time() + max(0, min($lifetime, self::LONGEST)), 'keys' => array_values($keys)]);
		return array_values($keys);
	}

	/**
	 * What write() kept, or null. Whoever can write this file can sign in as anyone, and the
	 * default folder is shared with every account on the server. So it must be a plain file that
	 * belongs to the user PHP runs as, and that nobody else can write.
	 *
	 * @return array{fetched:int,expires:int,keys:array}|null
	 */
	private function read(): ?array
	{
		clearstatcache(true, $this->file);
		$entry = @lstat($this->file);
		$handle = $entry !== false && ($entry['mode'] & 0170000) === 0100000 ? @fopen($this->file, 'rb') : false;
		if ($handle === false) {
			return null;
		}
		try {
			$opened = fstat($handle);
			$trusted = $opened !== false
				&& $opened['ino'] === $entry['ino'] && $opened['dev'] === $entry['dev'] // not swapped for a link since
				&& $opened['nlink'] === 1
				&& $opened['uid'] === $this->processUser()
				&& (PHP_OS_FAMILY === 'Windows' || ($opened['mode'] & 0022) === 0);
			$cached = $trusted ? json_decode((string) stream_get_contents($handle), true) : null;
		} finally {
			fclose($handle);
		}
		// A time in the future (the clock was set back) would keep old keys for too long
		$valid = is_array($cached) && is_int($cached['fetched'] ?? null) && is_int($cached['expires'] ?? null) && is_array($cached['keys'] ?? null)
			&& $cached['fetched'] <= time() && $cached['expires'] <= $cached['fetched'] + self::LONGEST;
		return $valid ? $cached : null;
	}

	/** Best effort. A private temporary file moved into place replaces a planted link instead of following it. */
	private function write(array $cached): void
	{
		$dir = dirname($this->file);
		$temp = is_dir($dir) && is_writable($dir) ? @tempnam($dir, 'pooch-google-') : false;
		if ($temp === false) {
			return;
		}
		if (@file_put_contents($temp, json_encode($cached)) === false || !@rename($temp, $this->file)) {
			@unlink($temp);
		}
	}

	/** The user PHP runs as: the owner of a file it just made (the posix extension isn't always there) */
	private function processUser(): int
	{
		if ($this->processUser === null) {
			$file = tmpfile();
			$this->processUser = $file === false ? -1 : (int) (fstat($file)['uid'] ?? -1);
		}
		return $this->processUser;
	}
}
