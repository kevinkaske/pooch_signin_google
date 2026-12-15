<?php
declare(strict_types=1);

namespace PoochSigninGoogle\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use PoochSigninGoogle\Settings;

final class SettingsTest extends TestCase
{
	public function testDefaults(): void
	{
		$settings = Settings::fromConfig([]);
		self::assertFalse($settings['configured']);
		self::assertSame('/google/callback', $settings['callback_path']);
		self::assertSame(sys_get_temp_dir(), $settings['cache_dir']);
		self::assertNull($settings['hd']);
		self::assertNull($settings['max_auth_age']);
	}

	public function testClientIdAndSecret(): void
	{
		$settings = Settings::fromConfig(['google' => ['client_id' => " id\n", 'client_secret' => 'secret', 'hd' => 'Example.COM']]);
		self::assertTrue($settings['configured']);
		self::assertSame('id', $settings['client_id']);
		self::assertSame('example.com', $settings['hd']);
		foreach ([null, false, '', ' '] as $missing) {
			self::assertFalse(Settings::fromConfig(['google' => ['client_id' => 'id', 'client_secret' => $missing]])['configured']);
		}
	}

	public static function mistakes(): array
	{
		return [
			'unknown' => [['client_secrt' => 'x'], 'client_secrt'],
			'old name' => [['hosted_domain' => 'example.com'], 'hosted_domain'],
			'not text' => [['client_id' => 5], 'client_id'],
			'empty hd' => [['hd' => ''], 'hd'],
			'unset hd' => [['hd' => false], 'hd'],
			'any hd' => [['hd' => '*'], 'hd'],
			'hd is an email' => [['hd' => 'pat@example.com'], 'hd'],
			'hd with a newline' => [['hd' => "example.com\n"], 'hd'],
			'age as text' => [['max_auth_age' => '600'], 'max_auth_age'],
			'age of 0' => [['max_auth_age' => 0], 'max_auth_age'],
			'other site' => [['callback_path' => 'https://evil.example/'], 'callback_path'],
			'query' => [['callback_path' => '/google/callback?x=1'], 'callback_path'],
			'cache_dir' => [['cache_dir' => ''], 'cache_dir'],
		];
	}

	#[DataProvider('mistakes')]
	public function testMistakesThrow(array $settings, string $named): void
	{
		$this->expectException(InvalidArgumentException::class);
		$this->expectExceptionMessage($named);
		Settings::fromConfig(['google' => $settings]);
	}

	public function testErrorsNeverShowTheSecret(): void
	{
		try {
			Settings::fromConfig(['google' => ['client_secret' => ['hunter2']]]);
			self::fail('expected an exception');
		} catch (InvalidArgumentException $e) {
			self::assertStringNotContainsString('hunter2', $e->getMessage());
		}
	}
}
