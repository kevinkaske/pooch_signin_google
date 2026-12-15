# Changelog

What changed in each release of pooch_signin_google.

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

[0.1.0]: https://github.com/kevinkaske/pooch_signin_google/releases/tag/v0.1.0
