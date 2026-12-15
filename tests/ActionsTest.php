<?php
declare(strict_types=1);

namespace PoochSigninGoogle\Tests;

use InvalidArgumentException;
use MysqliDb;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use PoochHttpException;
use PoochHttp;
use PoochSignin\Identities;
use PoochSignin\Intent;
use PoochSignin\Method;
use PoochSignin\Methods;
use PoochSigninGoogle\GoogleActions;
use ReflectionClass;
use ReflectionMethod;

#[RunTestsInSeparateProcesses] // each starts its own session
final class ActionsTest extends TestCase
{
	private const SUB = '110169484474386276334';

	private MysqliDb $db;
	private Identities $identities;
	private FakeGoogle $google;
	private array $settings;
	private string $dir;

	protected function setUp(): void
	{
		global $config;
		$this->db = TestDatabase::create() ?? self::markTestSkipped('MySQL is not available.');
		$this->dir = sys_get_temp_dir().'/pooch-google-test-'.bin2hex(random_bytes(4));
		mkdir($this->dir);
		ini_set('error_log', $this->dir.'/log');
		$config = ['address' => 'https://app.example', 'signin' => ['after_sign_in' => '/home'],
			'google' => ['client_id' => FakeGoogle::CLIENT_ID, 'client_secret' => FakeGoogle::SECRET, 'cache_dir' => $this->dir]];
		$this->settings = &$config;
		$this->identities = new Identities($this->db);
		$this->google = new FakeGoogle();
		Methods::register(new Method('other', 'Other', '/other/start'));
		session_start(['use_cookies' => 0, 'cache_limiter' => '', 'save_path' => sys_get_temp_dir()]);
		$_SESSION = [];
		$_GET = [];
	}

	protected function tearDown(): void
	{
		if (isset($this->dir)) {
			array_map('unlink', glob($this->dir.'/*') ?: []);
			rmdir($this->dir);
		}
	}

	private function controller(): FakeController
	{
		return new FakeController($this->db, $this->settings);
	}

	/** Where the action sent the visitor */
	private function visit(string $action, array $get = [], ?FakeController $c = null): string
	{
		$_GET = $get;
		$c ??= $this->controller();
		try {
			$c->$action();
		} catch (Stopped $stopped) {
			return $stopped->getMessage();
		}
		self::fail('expected a redirect');
	}

	/** Goes to Google, and signs in there: what they come back with */
	private function atGoogle(): array
	{
		$url = $this->visit('start');
		self::assertStringStartsWith('https://accounts.google.com/', $url);
		return $this->google->signIn($url);
	}

	/** Signs in with another method, as its plugin would */
	private function other(string $subject, ?string $email = null): int
	{
		$c = $this->controller();
		try {
			$c->signinComplete('other', $subject, ['email' => $email, 'email_verified' => $email !== null, 'fresh' => true]);
		} catch (Stopped) {
		}
		return (int) $c->signinUserId();
	}

	private function users(): int
	{
		return (int) $this->db->getValue('users', 'COUNT(*)');
	}

	private function log(): string
	{
		return is_file($this->dir.'/log') ? file_get_contents($this->dir.'/log') : '';
	}

	private function assertNotSignedIn(): void
	{
		self::assertNull($this->controller()->signinUserId());
		self::assertSame(0, $this->users());
	}

	public function testItRegistersWithTheCore(): void
	{
		$method = Methods::find('google');
		self::assertSame(['Google', '/google/start', 'google/_button'], [$method->label, $method->startPath, $method->partial]);
		self::assertFileExists(dirname(__DIR__).'/setup/views/'.$method->partial.'.php');
	}

	public function testSigningIn(): void
	{
		$_SESSION['signin_return_to'] = '/orders/5';
		$c = $this->controller();
		self::assertSame('/orders/5', $this->visit('callback', $this->atGoogle(), $c));
		$pat = $c->signinUserId();
		self::assertSame($pat, $this->identities->userFor('google', self::SUB));
		self::assertSame([$pat, 'google', ['email' => 'pat@gmail.com', 'email_verified' => true, 'name' => 'Pat Smith', 'fresh' => true]], $c->signedIn);
		self::assertSame('/login', $this->visit('start'), 'already signed in');

		// The same account, even with a new email address
		$_SESSION = [];
		$this->google->claims = ['email' => 'new@gmail.com'];
		self::assertSame('/home', $this->visit('callback', $this->atGoogle()));
		self::assertSame($pat, $this->controller()->signinUserId());
		self::assertSame(1, $this->users());
		self::assertSame('', $this->log());
	}

	public function testEmailVerifiedMustBeTrue(): void
	{
		foreach ([false, 'true', 1, null] as $i => $verified) {
			$_SESSION = [];
			$this->google->claims = ['sub' => 'g-'.$i, 'email_verified' => $verified];
			$c = $this->controller();
			self::assertSame('/home', $this->visit('callback', $this->atGoogle(), $c));
			self::assertFalse($c->signedIn[2]['email_verified']);
		}
	}

	public function testTheSameAnswerDoesntWorkTwice(): void
	{
		$back = $this->atGoogle();
		$this->visit('callback', $back);
		$_SESSION = ['google_signin' => null];
		self::assertSame('/login', $this->visit('callback', $back));
		self::assertNull($this->controller()->signinUserId());
		self::assertSame(1, $this->google->tokenRequests, 'refused before asking Google');
	}

	public function testAWrongStateUsesTheFlowUp(): void
	{
		foreach (['wrong', '', null, ['x']] as $state) {
			$back = $this->atGoogle();
			self::assertSame('/login', $this->visit('callback', ['state' => $state] + $back));
			self::assertStringContainsString('expired', (string) getFlash('error'));
			self::assertSame('/login', $this->visit('callback', $back), 'the right state, too late');
		}
		self::assertSame('/login', $this->visit('callback', ['code' => 'x']));
		self::assertSame(0, $this->google->tokenRequests);
		$this->assertNotSignedIn();
	}

	public function testSomeoneElsesAnswerDoesntSignYouIn(): void
	{
		$mallory = $this->atGoogle();
		$_SESSION = [];
		self::assertSame('/login', $this->visit('callback', $mallory), 'no flow of your own');
		$this->atGoogle();
		self::assertSame('/login', $this->visit('callback', $mallory), 'or another one');
		$this->assertNotSignedIn();
	}

	public function testATokenFromAnotherSignInIsRefused(): void
	{
		$back = $this->atGoogle();
		$this->google->claims = ['nonce' => 'from-before'];
		self::assertSame('/login', $this->visit('callback', $back));
		self::assertStringContainsString('nonce', $this->log());
		$this->assertNotSignedIn();
	}

	public function testAMissingVerifierStopsBeforeAskingGoogle(): void
	{
		$back = $this->atGoogle();
		unset($_SESSION['google_signin']['verifier']);
		self::assertSame('/login', $this->visit('callback', $back));
		self::assertStringContainsString('code_verifier', $this->log());
		self::assertSame(0, $this->google->tokenRequests);
		$this->assertNotSignedIn();
	}

	public function testItExpires(): void
	{
		$back = $this->atGoogle();
		$_SESSION['google_signin']['expires'] = time() - 1;
		self::assertSame('/login', $this->visit('callback', $back));
		$this->assertNotSignedIn();
	}

	public function testCancelingAndOtherErrors(): void
	{
		$state = $this->atGoogle()['state'];
		self::assertSame('/login', $this->visit('callback', ['state' => $state, 'error' => 'access_denied']));
		self::assertSame('Google sign-in was canceled.', getFlash('error'));
		self::assertSame('', $this->log());

		$state = $this->atGoogle()['state'];
		$this->visit('callback', ['state' => $state, 'error' => "x\nforged log line"]);
		self::assertStringContainsString('unknown error', $this->log());
		self::assertStringNotContainsString('forged', $this->log());

		self::assertSame('/login', $this->visit('callback', ['state' => 'wrong', 'error' => 'access_denied']));
		self::assertStringContainsString('expired', (string) getFlash('error'));
		$this->assertNotSignedIn();
	}

	public function testFailuresAtGoogleSayLittleAndKeepTheSecretOutOfTheLog(): void
	{
		$back = $this->atGoogle();
		$this->settings['google']['client_secret'] = 'a-mistyped-secret';
		self::assertSame('/login', $this->visit('callback', $back));
		self::assertStringContainsString('invalid_client', $this->log());
		self::assertSame('Google couldn\'t sign you in. Please try again.', getFlash('error'));

		$back = $this->atGoogle();
		$verifier = $_SESSION['google_signin']['verifier'];
		PoochHttp::fake(fn () => throw new PoochHttpException('Couldn\'t reach oauth2.googleapis.com: timed out'));
		self::assertSame('/login', $this->visit('callback', $back));
		foreach (['a-mistyped-secret', $verifier, $back['code']] as $secret) {
			self::assertStringNotContainsString($secret, $this->log());
		}
		$this->assertNotSignedIn();
	}

	public function testOnlyTheWorkspaceDomain(): void
	{
		$this->settings['google']['hd'] = 'example.com';
		self::assertSame('/login', $this->visit('callback', $this->atGoogle()));
		self::assertStringContainsString('example.com', (string) getFlash('error'));
		$this->assertNotSignedIn();
		$this->google->claims = ['hd' => 'example.com'];
		self::assertSame('/home', $this->visit('callback', $this->atGoogle()));
	}

	public function testAddingItToAnAccount(): void
	{
		$ana = $this->other('o-1');
		Intent::begin('link', 'google', $ana);
		self::assertSame('/account', $this->visit('callback', $this->atGoogle()));
		self::assertSame($ana, $this->identities->userFor('google', self::SUB));
		self::assertSame(1, $this->users());

		Intent::begin('link', 'google', $ana);
		$state = $this->atGoogle()['state'];
		self::assertSame('/account', $this->visit('callback', ['state' => $state, 'error' => 'access_denied']), 'back to the account page');
	}

	public function testAddingTooLateNeverMakesOrSwitchesAccounts(): void
	{
		$ana = $this->other('o-1');
		Intent::begin('link', 'google', $ana);
		$back = $this->atGoogle();
		Intent::clear(); // as when it expires
		self::assertSame('/login', $this->visit('callback', $back));

		Intent::begin('link', 'google', $ana);
		$back = $this->atGoogle();
		$_SESSION[Intent::SESSION_KEY]['mode'] = 'confirm';
		self::assertSame('/signin/connect', $this->visit('callback', $back));

		// And a plain sign-in isn't added to an account that started waiting since
		$_SESSION = [];
		$back = $this->atGoogle();
		Intent::begin('link', 'google', $this->other('o-1'));
		self::assertSame('/account', $this->visit('callback', $back));

		self::assertNull($this->identities->userFor('google', self::SUB));
		self::assertSame($ana, $this->controller()->signinUserId());
		self::assertSame(1, $this->users());
		self::assertSame(0, $this->google->tokenRequests);
	}

	public function testConnectingAnAccountWithTheSameEmail(): void
	{
		$pat = $this->other('o-pat', 'pat@gmail.com');
		$_SESSION = [];
		self::assertSame('/signin/connect', $this->visit('callback', $this->atGoogle()));
		self::assertNull($this->controller()->signinUserId());
		Intent::begin('confirm', 'other', null);
		self::assertSame($pat, $this->other('o-pat', 'pat@gmail.com'));
		self::assertSame($pat, $this->identities->userFor('google', self::SUB));

		// And the other way: Google confirms the account
		$_SESSION = [];
		$this->other('o-second', 'pat@gmail.com');
		Intent::begin('confirm', 'google', null);
		self::assertSame('/home', $this->visit('callback', $this->atGoogle()));
		self::assertSame($pat, $this->identities->userFor('other', 'o-second'));
	}

	public function testAnAddressGoogleDoesntVouchForIsntOfferedAnAccount(): void
	{
		$this->other('o-pat', 'pat@elsewhere.example');
		$_SESSION = [];
		$this->google->claims = ['email' => 'pat@elsewhere.example'];
		$c = $this->controller();
		self::assertSame('/home', $this->visit('callback', $this->atGoogle(), $c), 'a separate account, with no offer');
		self::assertSame('pat@elsewhere.example', $c->signedIn[2]['email']);
		self::assertFalse($c->signedIn[2]['email_verified']);
		self::assertSame(2, $this->users());

		$_SESSION = [];
		$this->google->claims = ['sub' => 'g-work', 'email' => 'pat@elsewhere.example', 'hd' => 'elsewhere.example'];
		self::assertSame('/signin/connect', $this->visit('callback', $this->atGoogle()), 'Workspace vouches for it');
	}

	public function testAccountsByEmail(): void
	{
		$this->settings['signin']['accounts_by_email'] = true;
		try {
			$this->controller()->signinUserId();
		} catch (InvalidArgumentException) {
			self::markTestSkipped('Needs pooch_signin 0.2.');
		}
		$pat = $this->other('o-pat', 'pat@gmail.com');
		$_SESSION = [];
		self::assertSame('/home', $this->visit('callback', $this->atGoogle()));
		self::assertSame($pat, $this->controller()->signinUserId(), 'Gmail joins the account');

		// Google's claim alone opens nothing, whether or not there's an account
		$_SESSION = [];
		$ana = $this->other('o-ana', 'ana@elsewhere.example');
		$_SESSION = [];
		foreach (['ana@elsewhere.example', 'new@elsewhere.example'] as $email) {
			$this->google->claims = ['sub' => 'g-ana', 'email' => $email];
			self::assertSame('/login', $this->visit('callback', $this->atGoogle()));
			self::assertNull($this->controller()->signinUserId());
		}
		self::assertSame(2, $this->users());

		// But it can be added to an account, and signs in from then on
		$this->google->claims = ['sub' => 'g-ana', 'email' => 'ana@elsewhere.example'];
		$this->other('o-ana', 'ana@elsewhere.example');
		Intent::begin('link', 'google', $ana);
		self::assertSame('/account', $this->visit('callback', $this->atGoogle()));
		$_SESSION = [];
		self::assertSame('/home', $this->visit('callback', $this->atGoogle()));
		self::assertSame($ana, $this->controller()->signinUserId());
	}

	public function testMaxAuthAgeOnlyAppliesToAddingAndConfirming(): void
	{
		$this->settings['google']['max_auth_age'] = 600;
		self::assertStringNotContainsString('max_age', $this->visit('start'));
		self::assertSame('/home', $this->visit('callback', $this->atGoogle()));

		$ana = $this->controller()->signinUserId();
		foreach ([['auth_time' => time() - 7200], ['auth_time' => null]] as $claims) {
			$this->google->claims = ['sub' => 'g-2'] + $claims;
			Intent::begin('link', 'google', $ana);
			self::assertStringContainsString('max_age=600', $this->visit('start'));
			self::assertSame('/account', $this->visit('callback', $this->atGoogle()));
			self::assertNull($this->identities->userFor('google', 'g-2'));
		}
		$this->google->claims = ['sub' => 'g-2', 'auth_time' => time() - 5];
		Intent::begin('link', 'google', $ana);
		self::assertSame('/account', $this->visit('callback', $this->atGoogle()));
		self::assertSame($ana, $this->identities->userFor('google', 'g-2'));
	}

	public function testWithoutAClientId(): void
	{
		$this->settings['google'] = [];
		self::assertSame('/login', $this->visit('start'));
		self::assertStringContainsString('isn\'t set up', (string) getFlash('error'));
		self::assertStringContainsString('client_id', $this->log());
	}

	public function testNothingWorksWhenTheAppDoesntOfferIt(): void
	{
		$back = $this->atGoogle();
		$this->settings['signin']['methods'] = ['other'];
		self::assertSame('404', $this->visit('start'));
		self::assertSame('404', $this->visit('callback', $back));
		$this->assertNotSignedIn();
	}

	public function testOnlyTheActionsArePublic(): void
	{
		$public = array_map(fn ($m) => $m->getName(), (new ReflectionClass(GoogleActions::class))->getMethods(ReflectionMethod::IS_PUBLIC));
		sort($public);
		self::assertSame(['callback', 'start'], $public);
	}
}
