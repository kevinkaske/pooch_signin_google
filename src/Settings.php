<?php
declare(strict_types=1);

namespace PoochSigninGoogle;

use InvalidArgumentException;
use PoochSignin\ReturnPath;

/**
 * Reads $config['google'] and fills in defaults. Only the client id and secret are needed:
 *
 *   $config['google'] = array(
 *       'client_id'     => env('GOOGLE_CLIENT_ID'),
 *       'client_secret' => env('GOOGLE_CLIENT_SECRET'),
 *   );
 */
final class Settings
{
	private const DEFAULTS = [
		// From Google Cloud Console. Keep the secret out of source control.
		'client_id' => null,
		'client_secret' => null,
		// Only let in accounts of this Google Workspace domain, such as 'example.com'
		'hd' => null,
		// When adding Google to an account or confirming one, refuse a Google session older than
		// this many seconds. Google only says how old it is for apps it has verified (see the README).
		'max_auth_age' => null,
		// Where Google sends people back to, without the folder your app is served from
		'callback_path' => '/google/callback',
		// Where Google's public keys are kept between requests. null for the system's temporary folder.
		'cache_dir' => null,
	];

	/** @return array<string,mixed> with 'configured' => whether there's a client id and secret */
	public static function fromConfig(array $config): array
	{
		$given = $config['google'] ?? [];
		if (!is_array($given)) {
			throw new InvalidArgumentException("\$config['google'] must be an array.");
		}
		$unknown = array_diff(array_keys($given), array_keys(self::DEFAULTS));
		if ($unknown !== []) {
			throw new InvalidArgumentException('Unknown google setting: '.implode(', ', $unknown).'.');
		}
		$settings = array_merge(self::DEFAULTS, $given);

		// These messages never include the value: one of them is a secret
		foreach (['client_id', 'client_secret'] as $name) {
			// env() gives null, and getenv() false, for a variable that isn't set
			$value = $settings[$name] ?? '';
			$value = $value === false ? '' : $value;
			if (!is_string($value)) {
				throw new InvalidArgumentException("google {$name} must be text.");
			}
			$settings[$name] = trim($value);
		}
		$settings['configured'] = $settings['client_id'] !== '' && $settings['client_secret'] !== '';

		if ($settings['hd'] !== null) {
			// Not '' either: a missing variable must not quietly let everyone in
			if (!is_string($settings['hd']) || !preg_match('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/iD', $settings['hd'])) {
				throw new InvalidArgumentException("google hd must be a domain, such as 'example.com', or null to let in any Google account.");
			}
			$settings['hd'] = strtolower($settings['hd']);
		}
		if ($settings['max_auth_age'] !== null && (!is_int($settings['max_auth_age']) || $settings['max_auth_age'] < 1)) {
			throw new InvalidArgumentException('google max_auth_age must be a whole number of seconds, or null.');
		}
		if (ReturnPath::safe($settings['callback_path'], '') === '' || strpbrk($settings['callback_path'], '?#') !== false) {
			throw new InvalidArgumentException("google callback_path must be a path in your app, such as '/google/callback'.");
		}
		$settings['cache_dir'] ??= sys_get_temp_dir();
		if (!is_string($settings['cache_dir']) || $settings['cache_dir'] === '') {
			throw new InvalidArgumentException('google cache_dir must be a folder, or null.');
		}
		return $settings;
	}
}
