<?php
declare(strict_types=1);

namespace PoochSigninGoogle\Tests;

use Firebase\JWT\JWT;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use PoochHttp;
use PoochSigninGoogle\Client;
use PoochSigninGoogle\Keys;
use PoochSigninGoogle\SignInRefused;
use RuntimeException;
use Throwable;

final class ClientTest extends TestCase
{
	private string $dir;
	private FakeGoogle $google;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir().'/pooch-google-test-'.bin2hex(random_bytes(4));
		mkdir($this->dir);
		$this->google = new FakeGoogle();
	}

	protected function tearDown(): void
	{
		PoochHttp::fake(null);
		array_map('unlink', glob($this->dir.'/*') ?: []);
		rmdir($this->dir);
	}

	private function client(?string $hd = null): Client
	{
		return new Client(FakeGoogle::CLIENT_ID, FakeGoogle::SECRET, 'https://app.example/google/callback', new Keys($this->dir), $hd);
	}

	private function cacheFile(): string
	{
		return $this->dir.'/pooch-signin-google-keys.json';
	}

	/** Changes what's in the cache, keeping the file's owner and permissions */
	private function editCache(array $changes): void
	{
		file_put_contents($this->cacheFile(), json_encode($changes + json_decode(file_get_contents($this->cacheFile()), true)));
	}

	private function assertRejected(string $message, string $token, ?Client $client = null, ?int $maxAuthAge = null): void
	{
		try {
			($client ?? $this->client())->verify($token, 'n1', $maxAuthAge);
		} catch (Throwable $e) {
			self::assertStringContainsString($message, $e->getMessage());
			return;
		}
		self::fail('the token was accepted');
	}

	public function testTheAddressToSendPeopleTo(): void
	{
		$flow = $this->client('example.com')->start();
		[$page, $query] = explode('?', $flow['url'], 2);
		parse_str($query, $q);
		self::assertSame('https://accounts.google.com/o/oauth2/v2/auth', $page);
		self::assertSame([
			'response_type' => 'code',
			'client_id' => FakeGoogle::CLIENT_ID,
			'redirect_uri' => 'https://app.example/google/callback',
			'scope' => 'openid email profile',
			'state' => $flow['state'],
			'nonce' => $flow['nonce'],
			'code_challenge' => FakeGoogle::base64Url(hash('sha256', $flow['verifier'], true)),
			'code_challenge_method' => 'S256',
			'prompt' => 'select_account',
			'hd' => 'example.com',
		], $q);
		self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', $flow['verifier']);
		self::assertCount(4, array_unique($flow));
		self::assertNotSame($flow['state'], $this->client()->start()['state']);
		self::assertStringNotContainsString(FakeGoogle::SECRET, $flow['url']);

		parse_str(explode('?', $this->client()->start(600)['url'], 2)[1], $q);
		self::assertSame('600', $q['max_age']);
		self::assertSame(['id_token' => ['auth_time' => ['essential' => true]]], json_decode($q['claims'], true));
	}

	public function testSigningIn(): void
	{
		$flow = $this->client()->start();
		$back = $this->google->signIn($flow['url']);
		$claims = $this->client()->finish($back['code'], $flow['verifier'], $flow['nonce']);
		self::assertSame('110169484474386276334', $claims['sub']);
		$this->expectExceptionMessage('invalid_grant'); // a code works once
		$this->client()->finish($back['code'], $flow['verifier'], $flow['nonce']);
	}

	public function testBothOfGooglesIssuers(): void
	{
		self::assertSame('accounts.google.com', $this->client()->verify($this->google->token('n1', ['iss' => 'accounts.google.com']), 'n1')['iss']);
	}

	public static function badClaims(): array
	{
		return [
			'other issuer' => [['iss' => 'https://accounts.google.com.evil.example'], 'issuer'],
			'issuer with a slash' => [['iss' => 'https://accounts.google.com/'], 'issuer'],
			'no issuer' => [['iss' => null], 'issuer'],
			'other audience' => [['aud' => 'client-2.apps.googleusercontent.com'], 'another app'],
			'several audiences' => [['aud' => [FakeGoogle::CLIENT_ID, 'client-2']], 'another app'],
			'no audience' => [['aud' => null], 'another app'],
			'other authorized party' => [['azp' => 'client-2'], 'another app'],
			'expired' => [['exp' => time() - 120], 'Expired'],
			'no expiry' => [['exp' => null], 'expired'],
			'expiry as text' => [['exp' => (string) (time() + 3600)], 'expired'],
			'from the future' => [['iat' => time() + 600], 'iat'],
			'from the future, with nbf' => [['iat' => time() + 600, 'nbf' => time()], 'issue time'],
			'no issue time' => [['iat' => null], 'issue time'],
			'other nonce' => [['nonce' => 'n2'], 'nonce'],
			'no nonce' => [['nonce' => null], 'nonce'],
			'nonce of true' => [['nonce' => true], 'nonce'],
			'no subject' => [['sub' => null], 'account id'],
			'empty subject' => [['sub' => ''], 'account id'],
			'subject as a number' => [['sub' => 110169], 'account id'],
			'long subject' => [['sub' => str_repeat('1', 256)], 'account id'],
		];
	}

	#[DataProvider('badClaims')]
	public function testRejectsBadClaims(array $changes, string $message): void
	{
		$this->assertRejected($message, $this->google->token('n1', $changes));
	}

	public function testAllowsForClocksThatDifferALittle(): void
	{
		JWT::$leeway = 5;
		try {
			$this->client()->verify($this->google->token('n1', ['exp' => time() - 30]), 'n1');
			$this->client()->verify($this->google->token('n1', ['iat' => time() + 30]), 'n1');
			self::assertSame(5, JWT::$leeway, 'the app\'s own setting');
		} finally {
			JWT::$leeway = 0;
		}
	}

	public function testAnEmptyNonceNeverMatches(): void
	{
		$this->expectExceptionMessage('nonce');
		$this->client()->verify($this->google->token('n1', ['nonce' => '']), '');
	}

	public function testOnlyRs256(): void
	{
		$this->client()->verify($this->google->token('n1'), 'n1'); // the keys are cached
		[, $payload, $signature] = explode('.', $this->google->token('n1'));
		foreach (['none', 'None', 'RS512', 'ES256', ['RS256'], null] as $alg) {
			$header = FakeGoogle::base64Url(json_encode(['alg' => $alg, 'kid' => 'k1']));
			$this->assertRejected('RS256', $header.'.'.$payload.'.'.$signature);
			$this->assertRejected('RS256', $header.'.'.$payload.'.');
		}
		// The classic mix-up: Google's public key used as a shared HS256 secret
		$public = FakeGoogle::publicPem($this->google->keys['k1']);
		$claims = json_decode(base64_decode(strtr($payload, '-_', '+/')), true);
		$this->assertRejected('RS256', JWT::encode($claims, $public, 'HS256', 'k1'));
		// And a real RS512 signature by the right key
		$this->assertRejected('RS256', JWT::encode($claims, FakeGoogle::pem($this->google->keys['k1']), 'RS512', 'k1'));
	}

	public function testRejectsBadSignatures(): void
	{
		$this->assertRejected('Signature verification failed', $this->google->token('n1', [], 'k1', FakeGoogle::key()));
		[$header, , $signature] = explode('.', $this->google->token('n1'));
		[, $other] = explode('.', $this->google->token('n1', ['sub' => '666']));
		$this->assertRejected('Signature verification failed', $header.'.'.$other.'.'.$signature);
		$this->assertRejected('Signature verification failed', $header.'.'.$other.'.');
		$this->assertRejected('segments', $header.'.'.$other);
		foreach (['', 'x', '...', $header] as $junk) {
			$this->assertRejected('', $junk);
		}
	}

	public function testRejectsHeadersItCantCheck(): void
	{
		[, $payload, $signature] = explode('.', $this->google->token('n1'));
		foreach ([['alg' => 'RS256'], ['alg' => 'RS256', 'kid' => ['k1']], ['alg' => 'RS256', 'kid' => 'k1', 'crit' => ['exp']]] as $header) {
			$this->assertRejected('header', FakeGoogle::base64Url(json_encode($header)).'.'.$payload.'.'.$signature);
		}
	}

	public function testAnUnknownKeyFetchesTheKeysAgainButNotEveryTime(): void
	{
		$good = $this->google->token('n1');
		$this->client()->verify($good, 'n1');
		$this->client()->verify($good, 'n1');
		self::assertSame(1, $this->google->keyRequests, 'cached');

		$unknown = $this->google->token('n1', [], 'k9', FakeGoogle::key());
		$this->assertRejected('unknown key', $unknown);
		self::assertSame(1, $this->google->keyRequests, 'fetched a moment ago');

		$this->editCache(['fetched' => time() - 61]);
		for ($i = 0; $i < 5; $i++) {
			$this->assertRejected('unknown key', $unknown);
		}
		self::assertSame(2, $this->google->keyRequests, 'once a minute');

		$this->google->keys = ['k2' => FakeGoogle::key()]; // Google changes its keys
		$this->editCache(['fetched' => time() - 61]);
		self::assertSame('n1', $this->client()->verify($this->google->token('n1', [], 'k2'), 'n1')['nonce']);
		$this->assertRejected('unknown key', $good);
	}

	public function testKeysAreKeptAsLongAsGoogleSays(): void
	{
		$expires = function (array $headers): int {
			@unlink($this->cacheFile());
			$this->google->keyHeaders = $headers;
			$this->client()->verify($this->google->token('n1'), 'n1');
			return json_decode(file_get_contents($this->cacheFile()), true)['expires'] - time();
		};
		self::assertEqualsWithDelta(3600, $expires(['Cache-Control' => 'public, max-age=22858']), 2, 'an hour at most');
		self::assertEqualsWithDelta(200, $expires(['Cache-Control' => 'public, max-age=500', 'Age' => '300']), 2);
		self::assertEqualsWithDelta(3600, $expires([]), 2);
		self::assertEqualsWithDelta(0, $expires(['Cache-Control' => 'max-age=0']), 2);

		$before = $this->google->keyRequests;
		$this->client()->verify($this->google->token('n1'), 'n1');
		self::assertSame($before + 1, $this->google->keyRequests, 'expired');
	}

	public function testWeakAndForeignKeysAreRefused(): void
	{
		$weak = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
		$this->google->keys['weak'] = $weak;
		$payload = explode('.', $this->google->token('n1'))[1];
		$signed = FakeGoogle::base64Url('{"alg":"RS256","kid":"weak"}').'.'.$payload;
		openssl_sign($signed, $signature, $weak, OPENSSL_ALGO_SHA256);
		$this->assertRejected('', $signed.'.'.FakeGoogle::base64Url($signature));

		foreach ([['alg' => 'RS512'], ['use' => 'enc'], ['kty' => 'EC']] as $change) {
			$cached = json_decode(file_get_contents($this->cacheFile()), true);
			$this->editCache(['fetched' => time(), 'keys' => [$change + $cached['keys'][0]]]);
			$this->assertRejected('unknown key', $this->google->token('n1'));
			$this->editCache($cached);
		}
	}

	public function testIgnoresCachedKeysSomeoneElseCouldHaveWritten(): void
	{
		$evil = FakeGoogle::key();
		$rsa = openssl_pkey_get_details($evil)['rsa'];
		$planted = json_encode(['fetched' => time(), 'expires' => time() + 600, 'keys' => [
			['kty' => 'RSA', 'alg' => 'RS256', 'use' => 'sig', 'kid' => 'evil', 'n' => FakeGoogle::base64Url($rsa['n']), 'e' => FakeGoogle::base64Url($rsa['e'])],
		]]);
		$forged = $this->google->token('n1', [], 'evil', $evil);
		$file = $this->cacheFile();
		$plant = function () use ($file, $planted): void {
			@unlink($file);
			file_put_contents($file, $planted);
			chmod($file, 0600);
		};
		$plant();
		$this->client()->verify($forged, 'n1'); // this key would work, if the file could be trusted

		foreach ([0666, 0620, 0602] as $mode) {
			$plant();
			chmod($file, $mode);
			$this->assertRejected('unknown key', $forged);
		}
		$elsewhere = $this->dir.'/elsewhere.json';
		$plant();
		rename($file, $elsewhere);
		symlink($elsewhere, $file);
		$this->assertRejected('unknown key', $forged);
		self::assertSame($planted, file_get_contents($elsewhere), 'replaced the link, not what it pointed to');
		self::assertFalse(is_link($file));

		unlink($file);
		link($elsewhere, $file);
		$this->assertRejected('unknown key', $forged);

		$plant();
		$keys = new Keys($this->dir);
		(new \ReflectionProperty(Keys::class, 'processUser'))->setValue($keys, fileowner($file) + 1);
		$this->assertRejected('unknown key', $forged, new Client(FakeGoogle::CLIENT_ID, 'x', 'https://app.example/', $keys));

		self::assertSame(0600, fileperms($file) & 0777);
		self::assertCount(2, glob($this->dir.'/*'), 'no temporary files left');
	}

	public function testIgnoresADamagedCache(): void
	{
		foreach (['', 'x', '[]', '{"fetched":1}', json_encode(['fetched' => time() + 999, 'expires' => time() + 1500, 'keys' => []]), json_encode(['fetched' => time(), 'expires' => time() + 99999, 'keys' => []])] as $damaged) {
			file_put_contents($this->cacheFile(), $damaged);
			chmod($this->cacheFile(), 0600);
			$this->client()->verify($this->google->token('n1'), 'n1');
		}
		$missing = new Client(FakeGoogle::CLIENT_ID, 'x', 'https://app.example/', new Keys($this->dir.'/missing'));
		self::assertSame('n1', $missing->verify($this->google->token('n1'), 'n1')['nonce'], 'works without a cache');
	}

	public function testOnlyTheWorkspaceDomainWhenOneIsSet(): void
	{
		$client = $this->client('example.com');
		self::assertSame('Example.com', $client->verify($this->google->token('n1', ['hd' => 'Example.com']), 'n1')['hd']);
		// The email is at example.com in all of these
		foreach ([null, 'other.example', 'example.com.evil.example', ['example.com'], ''] as $hd) {
			try {
				$client->verify($this->google->token('n1', ['hd' => $hd]), 'n1');
				self::fail('expected an exception');
			} catch (SignInRefused $e) {
				self::assertStringContainsString('example.com', $e->getMessage());
			}
		}
	}

	public static function emails(): array
	{
		return [
			'gmail' => [true, ['email' => 'pat@gmail.com']],
			'googlemail' => [true, ['email' => 'pat@googlemail.com']],
			'gmail in capitals' => [true, ['email' => 'Pat@GMail.com']],
			'workspace' => [true, ['email' => 'pat@example.com', 'hd' => 'example.com']],
			'workspace in capitals' => [true, ['email' => 'pat@Example.com', 'hd' => 'eXample.com']],
			'workspace, address at another domain' => [false, ['email' => 'pat@other.example', 'hd' => 'example.com']],
			'workspace, address at a subdomain' => [false, ['email' => 'pat@mail.example.com', 'hd' => 'example.com']],
			'workspace, address at a longer domain' => [false, ['email' => 'pat@notexample.com', 'hd' => 'example.com']],
			'not google\'s' => [false, ['email' => 'pat@example.com']],
			'looks like gmail' => [false, ['email' => 'pat@notgmail.com']],
			'gmail in front' => [false, ['email' => 'pat@gmail.com.evil.example']],
			'two @' => [false, ['email' => 'pat@evil.example@gmail.com']],
			'line break' => [false, ['email' => "pat@gmail.com\n"]],
			'gmail, claim false' => [false, ['email' => 'pat@gmail.com', 'email_verified' => false]],
			'workspace, claim false' => [false, ['email' => 'pat@example.com', 'hd' => 'example.com', 'email_verified' => false]],
			'claim as text' => [false, ['email' => 'pat@gmail.com', 'email_verified' => 'true']],
			'no claim' => [false, ['email' => 'pat@gmail.com', 'email_verified' => null]],
			'no email' => [false, ['email' => null]],
			'odd hd' => [false, ['email' => 'pat@example.com', 'hd' => ['example.com']]],
		];
	}

	#[DataProvider('emails')]
	public function testEmailIsOnlyVerifiedWhenGoogleVouchesForIt(bool $expected, array $changes): void
	{
		self::assertSame($expected, Client::emailVerified($this->client()->verify($this->google->token('n1', $changes), 'n1')));
	}

	public function testAuthTimeWhenAsked(): void
	{
		$client = $this->client();
		$client->verify($this->google->token('n1', ['auth_time' => time() - 300]), 'n1', 600);
		$this->assertRejected('Sign out of Google', $this->google->token('n1', ['auth_time' => time() - 700]), $client, 600);
		$this->assertRejected('auth_time', $this->google->token('n1'), $client, 600);
	}

	public function testTokenErrorsDontRepeatWhatGoogleSaid(): void
	{
		$answers = [
			[[401, '{"error":"invalid_client","error_description":"the-client-secret is wrong"}'], 'HTTP 401, invalid_client'],
			[[400, '{"error":"<script>the-client-secret"}'], 'HTTP 400)'],
			[[500, 'the-client-secret'], 'HTTP 500)'],
			[[302, '', ['Location' => 'https://evil.example/']], 'HTTP 302)'],
			[[200, 'the-client-secret'], 'no ID token'],
			[[200, '{"id_token":["the-client-secret"]}'], 'no ID token'],
		];
		foreach ($answers as [$answer, $expected]) {
			$this->google->tokenAnswer = $answer;
			try {
				$this->client()->finish('code', 'verifier', 'n1');
				self::fail('expected an exception');
			} catch (RuntimeException $e) {
				self::assertStringContainsString($expected, $e->getMessage());
				self::assertStringNotContainsString('secret', $e->getMessage());
			}
		}
	}

	public function testTheWrongOrAMissingVerifierIsRefused(): void
	{
		$flow = $this->client()->start();
		$code = $this->google->signIn($flow['url'])['code'];
		try {
			$this->client()->finish($code, '', $flow['nonce']);
			self::fail('expected an exception');
		} catch (RuntimeException $e) {
			self::assertStringContainsString('code_verifier', $e->getMessage());
		}
		self::assertSame(0, $this->google->tokenRequests, 'nothing sent');
		$this->expectExceptionMessage('invalid_grant');
		$this->client()->finish($code, 'another-verifier', $flow['nonce']);
	}

	public function testNeedsAClientIdAndSecret(): void
	{
		$this->expectException(RuntimeException::class);
		new Client('id', '', 'https://app.example/', new Keys($this->dir));
	}
}
