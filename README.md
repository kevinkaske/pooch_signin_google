# pooch_signin_google

[Pooch Sign-in website](https://kevinkaske.github.io/pooch_signin/)

Sign in with Google for [Pooch](https://github.com/kevinkaske/pooch) apps. It's a sign-in method for
[pooch_signin](https://github.com/kevinkaske/pooch_signin), which keeps the accounts, so an app can offer it alone or
along with others, such as email links.

- OpenID Connect's authorization code flow, with PKCE, and a state and nonce that each work once.
- ID tokens are fully checked: the signature (RS256 only) against Google's own keys, the issuer, your client id, the
  times and the nonce.
- People are known by their Google account id, never their email address, and an address only counts as verified when
  Google [vouches for it](#which-email-addresses-count-as-verified).
- It can let in only one Google Workspace domain.
- No Google SDK. It needs only [firebase/php-jwt](https://github.com/firebase/php-jwt), and Pooch makes the requests.

Requires PHP 8.3+ with curl and openssl, Pooch 1.9.3+, and pooch_signin.

## Install

```shell
composer require kevinkaske/pooch_signin_google
```

This installs pooch_signin too.

## Set up

### In Google Cloud Console

1. Open [Google Auth Platform](https://console.cloud.google.com/auth/overview) in a project for your app, and fill in
   its name, support email and contact address.
2. Under **Audience**, choose **External** to let in any Google account, or **Internal** for only your own Workspace
   organization. An External app starts in testing, where only the test users you list can sign in: publish it when
   you're ready.
3. Under **Data Access**, add the scopes `openid`, `.../auth/userinfo.email` and `.../auth/userinfo.profile`. Google
   doesn't count these as sensitive.
4. Under **Clients**, create a client of type **Web application**. Add each address of your app to **Authorized redirect
   URIs**, exactly as it's served, with `/google/callback` on the end:
   - `https://www.example.com/google/callback`
   - `http://localhost:8000/google/callback` for development (a separate client for this is safer)

   For an app in a folder (`controller_indent`), include the folder: `https://www.example.com/portal/google/callback`.
   Google only allows `http://` for localhost.
5. Copy the client id and secret. Google shows the secret only once.

### In your app

1. Set up [pooch_signin](https://github.com/kevinkaske/pooch_signin#install): its migration, controller and views, and
   `SignedIn` and `signinCreateUser()` in your `ApplicationController`.
2. Copy `setup/google_controller.php` to `controllers/`, and `setup/views/google/` to `views/google/`.
3. Put the client id and secret in environment variables, or in a `.env` file that isn't in source control:

   ```
   GOOGLE_CLIENT_ID=1234-abcd.apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=...
   ```

   and read them in `config/config.php`:

   ```php
   $config['google'] = array(
   	'client_id' => env('GOOGLE_CLIENT_ID'),
   	'client_secret' => env('GOOGLE_CLIENT_SECRET'),
   );
   ```
4. Set `$config['sessions'] = true`, and `$config['address']` to your site's address: the redirect URI is built from it.

Installing it registers the method, and its button appears on the sign-in page. If you list `methods` in
`$config['signin']`, include `'google'`.

The button is in `views/google/_button.php`. Style it to suit your app, within
[Google's rules](https://developers.google.com/identity/branding-guidelines).

## Settings

In `$config['google']`:

| Key | Default | |
| --- | --- | --- |
| `client_id` | | From Google Cloud Console. |
| `client_secret` | | From Google Cloud Console. Keep it out of source control. |
| `hd` | `null` | A Google Workspace domain, such as `'example.com'`, to let in only its accounts. |
| `max_auth_age` | `null` | The oldest Google session, in seconds, that can add Google to an account or confirm one. See [below](#how-fresh-is-a-fresh-sign-in). |
| `callback_path` | `/google/callback` | Where Google sends people back to, if you route it elsewhere. Change it in Google Cloud Console too. |
| `cache_dir` | the system's temporary folder | Where Google's public keys are kept between requests. |

`hd` is checked against the domain Google says manages the account, not the email address. Anyone can make a personal
Google account with an address at your domain, and it isn't let in. It applies to this method only: if the app offers
others, they let in whoever they let in. Someone who leaves your organization can't sign in again, but stays signed in
to your app until their session ends.

On a server you share with others, set `cache_dir` to a folder only your app can write to. Keys in a file that another
user owns or could have changed are never used, but another user could stop them from being cached in a shared folder,
which makes each sign-in a little slower.

## Which email addresses count as verified

pooch_signin uses verified addresses to offer to connect accounts, and with its `accounts_by_email` setting a verified
address opens the account. So this plugin only says an address is verified when Google's `email_verified` claim is true
and Google [is the authority on who has it](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token):

- it ends in `@gmail.com` or `@googlemail.com`, or
- it's at the Google Workspace domain that manages the account (the `hd` claim).

People can also make a Google account with any other address, such as one at Yahoo or their own domain. Google checked
it then, but not since: the address may have passed to someone else, and its previous owner would still have the Google
account. Those people's addresses are passed on as unverified, whatever the claim says. The same goes for a Workspace
account whose address is at another of the organization's domains.

What it means for them depends on your pooch_signin settings:

- **By default** they can sign up and sign in with Google as usual, but aren't offered to connect to an existing account
  with the same address.
- **With `accounts_by_email` or `one_account_per_email`** they can't open an account with Google. They sign up another
  way, such as an [email link](https://github.com/kevinkaske/pooch_signin_passwordless), then add Google from their
  account page. From then on Google signs them in. Offer another method if you turn either of these on.

## How fresh is a fresh sign-in?

pooch_signin asks for a fresh sign-in before adding Google to an account, or using it to confirm one. Google
[doesn't let apps ask for the password again](https://developers.google.com/identity/siwg/security-bundle): it documents
no `prompt=login` or `max_age`. So this plugin always has the person choose their Google account, for that purpose, within
15 minutes, but someone already signed in to Google in that browser isn't asked for a password.

Google can say when the person last signed in to it. To use that:

1. Google must have verified your app, and it must be in production.
2. In Google Auth Platform, under **Settings > Advanced Settings**, turn on **Session age claims**.
3. Set `max_auth_age`, such as `3600` for an hour.

Anyone whose Google session is older is asked to sign out of Google and back in before adding or confirming. Without
steps 1 and 2 Google leaves the time out, and adding and confirming with Google are refused. Ordinary sign-ins aren't
affected.

## When it doesn't work

People only see a short message. The reason is in the error log, on a line starting `pooch_signin_google`:

| In the log, or on Google's page | |
| --- | --- |
| `redirect_uri_mismatch` (on Google's page) | The redirect URI in Google Cloud Console isn't exactly `$config['address']` plus `/google/callback`. |
| `invalid_client` | The client id or secret is wrong. |
| `invalid_grant` | Google didn't accept the code, such as one that's too old. Trying again gets a new one. |
| wrong issue time, `iat`, expired | The server's clock is off by more than a minute. |

"That Google sign-in expired" each time means the session was lost: check that `$config['address']` is the address people
really use, including `www`.

## Development

```shell
composer install
composer test
```

Nothing in the tests talks to Google. Some need MySQL: they create a `pooch_signin_google_test` database, as `root` with
no password unless `POOCH_SIGNIN_GOOGLE_TEST_DB_HOST`, `POOCH_SIGNIN_GOOGLE_TEST_DB_USER` and
`POOCH_SIGNIN_GOOGLE_TEST_DB_PASS` are set. Without it they're skipped.

## License

MIT
