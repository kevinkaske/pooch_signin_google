<?php
declare(strict_types=1);

namespace PoochSigninGoogle\Tests;

use MysqliDb;
use PoochSignin\SignedIn;
use PoochSigninGoogle\GoogleActions;

/** Stands in for an app's GoogleController: keeps what it was asked to do instead of exiting. */
final class FakeController
{
	use SignedIn;
	use GoogleActions {
		signinUserId as public;
		signinComplete as public;
	}

	public $values = [];
	public array $signedIn = [];

	public function __construct(public MysqliDb $db, public array $config)
	{
	}

	protected function signinCreateUser(array $profile): int
	{
		return (int) $this->db->insert('users', ['name' => $profile['name'] ?? null, 'email' => $profile['email'] ?? null]);
	}

	protected function signinSignedIn(int $userId, string $method, array $profile): void
	{
		$this->signedIn = [$userId, $method, $profile];
	}

	protected function signinNewSessionId(): void
	{
	}

	public function redirect($url, $allow_external = false)
	{
		// Like Pooch, which only leaves the site when asked to
		throw new Stopped(str_starts_with($url, 'https://') && !$allow_external ? 'refused '.$url : $url);
	}

	public function notFound()
	{
		throw new Stopped('404');
	}
}
