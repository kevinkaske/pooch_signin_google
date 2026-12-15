<?php
declare(strict_types=1);

namespace PoochSigninGoogle;

use PoochSignin\Intent;
use PoochSignin\Methods;
use PoochSignin\SignsIn;
use Throwable;

/**
 * Sign in with Google as a pooch_signin sign-in method. Copy setup/google_controller.php to
 * controllers/. Your ApplicationController needs PoochSignin\SignedIn and signinCreateUser(), as
 * in pooch_signin's README.
 *
 * Actions: /google/start, which sends people to Google, and /google/callback, where they come
 * back. Pooch routes the trait's public methods like any action; every helper here is private or
 * protected, so it can't be reached by URL.
 */
trait GoogleActions
{
	use SignsIn;

	/** GET /google/start: off to Google */
	public function start()
	{
		$this->googleRequireEnabled();
		$intent = Intent::for('google');
		// Signed in, and not here to add or confirm: the sign-in page sends them on
		if ($this->signinUserId() !== null && $intent === null) {
			$this->redirect($this->signinSettings()['login_path']);
		}
		$settings = $this->googleSettings();
		if (!$settings['configured']) {
			error_log('pooch_signin_google: set client_id and client_secret in $config[\'google\'].');
			$this->signinFailed('google', 'Google sign-in isn\'t set up yet.');
		}
		$flow = $this->googleClient()->start($intent === null ? null : $settings['max_auth_age']);
		$_SESSION['google_signin'] = [
			'state' => $flow['state'],
			'nonce' => $flow['nonce'],
			'verifier' => $flow['verifier'],
			'intent' => $intent,
			'expires' => time() + 900,
		];
		header('Cache-Control: no-store');
		$this->redirect($flow['url'], true);
	}

	/** GET /google/callback: Google sends people back here, with a code or an error */
	public function callback()
	{
		// The code is in this page's address
		header('Cache-Control: no-store');
		header('Referrer-Policy: no-referrer');
		$this->googleRequireEnabled();
		// Forgotten before anything is checked, so the state, nonce and verifier work once
		$flow = $_SESSION['google_signin'] ?? null;
		unset($_SESSION['google_signin']);

		$state = $_GET['state'] ?? null;
		if (!is_array($flow) || !is_string($flow['state'] ?? null) || $flow['state'] === '' || !is_string($state)
			|| !hash_equals($flow['state'], $state) || ($flow['expires'] ?? 0) < time()) {
			$this->signinFailed('google', 'That Google sign-in expired. Please try again.');
		}
		// It only does what it was started for. Adding Google to an account that took too long, for
		// example, would otherwise sign them in to a new account instead.
		$intent = Intent::for('google');
		if (($flow['intent'] ?? null) !== $intent) {
			$this->signinFailed('google', 'That took too long, or was started again somewhere else. Please try again.');
		}
		if (isset($_GET['error'])) {
			$denied = $_GET['error'] === 'access_denied';
			if (!$denied) {
				$error = is_string($_GET['error']) && preg_match('/^[a-z_]{1,40}$/D', $_GET['error']) ? $_GET['error'] : 'an unknown error';
				error_log('pooch_signin_google: Google answered with '.$error.'.');
			}
			$this->signinFailed('google', $denied ? 'Google sign-in was canceled.' : 'Google couldn\'t sign you in. Please try again.');
		}

		try {
			$code = $_GET['code'] ?? null;
			$claims = $this->googleClient()->finish(is_string($code) ? $code : '', (string) ($flow['verifier'] ?? ''), (string) ($flow['nonce'] ?? ''),
				$intent === null ? null : $this->googleSettings()['max_auth_age']);
		} catch (SignInRefused $e) {
			$this->signinFailed('google', $e->getMessage());
		} catch (Throwable $e) {
			error_log('pooch_signin_google: sign-in failed: '.$e->getMessage().'.');
			$this->signinFailed('google', 'Google couldn\'t sign you in. Please try again.');
		}
		$this->signinComplete('google', $claims['sub'], [
			'email' => is_string($claims['email'] ?? null) ? $claims['email'] : null,
			// Not just Google's claim: the core can open an account with a verified address
			'email_verified' => Client::emailVerified($claims),
			'name' => is_string($claims['name'] ?? null) ? $claims['name'] : null,
			// They chose the account at Google just now, for this. Google can't be made to ask for
			// the password again: see "How fresh is a fresh sign-in?" in the README.
			'fresh' => true,
		]);
	}

	protected function googleClient(): Client
	{
		$settings = $this->googleSettings();
		return new Client($settings['client_id'], $settings['client_secret'], appUrl($settings['callback_path']), new Keys($settings['cache_dir']), $settings['hd']);
	}

	/** @return array<string,mixed> */
	protected function googleSettings(): array
	{
		return Settings::fromConfig((array) $this->config);
	}

	/** 404 unless the app offers this method ($config['signin']['methods']) */
	private function googleRequireEnabled(): void
	{
		if (Methods::enabledMethod($this->signinSettings(), 'google') === null) {
			$this->notFound();
		}
	}
}
