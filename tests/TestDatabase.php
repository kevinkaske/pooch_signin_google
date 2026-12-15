<?php
declare(strict_types=1);

namespace PoochSigninGoogle\Tests;

use MysqliDb;

/**
 * A MySQL database named pooch_signin_google_test (created if missing), as root with no
 * password, or POOCH_SIGNIN_GOOGLE_TEST_DB_* environment variables.
 */
final class TestDatabase
{
	public const NAME = 'pooch_signin_google_test';

	/** A connection to a database with empty users and signin_identities tables, or null without MySQL. */
	public static function create(): ?MysqliDb
	{
		mysqli_report(MYSQLI_REPORT_OFF);
		$host = getenv('POOCH_SIGNIN_GOOGLE_TEST_DB_HOST') ?: 'localhost';
		$user = getenv('POOCH_SIGNIN_GOOGLE_TEST_DB_USER') ?: 'root';
		$pass = getenv('POOCH_SIGNIN_GOOGLE_TEST_DB_PASS') ?: '';
		$server = @new \mysqli($host, $user, $pass);
		if ($server->connect_errno) {
			return null;
		}
		$server->query('CREATE DATABASE IF NOT EXISTS `'.self::NAME.'` CHARACTER SET utf8mb4');
		$server->close();
		mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
		$db = new MysqliDb($host, $user, $pass, self::NAME);
		$db->rawQuery('DROP TABLE IF EXISTS signin_identities');
		$db->rawQuery('DROP TABLE IF EXISTS users');
		$db->rawQuery('CREATE TABLE users (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(190) NULL, email VARCHAR(254) NULL) DEFAULT CHARSET=utf8mb4');
		$migration = (string) file_get_contents(dirname(__DIR__).'/vendor/kevinkaske/pooch_signin/setup/20260101000000_create_signin_identities.php');
		preg_match('/CREATE TABLE .*?COLLATE=utf8mb4_unicode_ci/s', $migration, $create);
		$db->rawQuery($create[0]);
		return $db;
	}
}
