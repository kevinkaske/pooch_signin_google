# Changelog

What changed in each release of pooch_signin_google.

## [0.2.0] - 2026-12-15
Works with pooch_signin 0.2 as well as 0.1.

### Security
- An email address is only passed on as verified when Google is the authority on who has it: a `@gmail.com` or
  `@googlemail.com` address, or one at the Workspace domain in the `hd` claim, with `email_verified` true. Before, the
  claim alone was enough, and a previous owner of any other address could still have it. Google accounts with other
  addresses are no longer offered to connect to an account with the same address, and with `one_account_per_email` or
  `accounts_by_email` they can't open an account: people sign up another way, then add Google. See
  [Which email addresses count as verified](README.md#which-email-addresses-count-as-verified).

  Sign-ins saved by 0.1.0 are corrected when each person next signs in with Google. Before turning on
  `accounts_by_email`, correct them all at once. This also marks Workspace addresses unverified until their next
  sign-in:

  ```sql
  UPDATE signin_identities SET email_verified = 0
  WHERE method = 'google' AND email NOT LIKE '%@gmail.com' AND email NOT LIKE '%@googlemail.com';
  ```

## [0.1.0] - 2026-12-15
The first version: Sign in with Google, as a [pooch_signin](https://github.com/kevinkaske/pooch_signin) method.

- The authorization code flow with PKCE, and a state, nonce and verifier that work once, for 15 minutes.
- ID tokens are checked for an RS256 signature by one of Google's keys, and for the issuer, client id, times and nonce.
- Google's keys are cached as long as Google says, up to an hour, in a file only the app's user can write. An unknown key
  fetches them again, at most once a minute.
- `hd` lets in only one Google Workspace domain.
- `max_auth_age` refuses an old Google session when adding Google to an account or confirming one, for apps Google has
  verified.
- A sign-in started to add Google to an account only does that: if it takes too long, it never makes a second account.

[0.2.0]: https://github.com/kevinkaske/pooch_signin_google/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kevinkaske/pooch_signin_google/releases/tag/v0.1.0
