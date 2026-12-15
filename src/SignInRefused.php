<?php
declare(strict_types=1);

namespace PoochSigninGoogle;

use RuntimeException;

/**
 * Google vouched for the person, but this app's settings don't let that sign-in through. The
 * message is written for them. Every other exception's message is only for the error log.
 */
final class SignInRefused extends RuntimeException
{
}
