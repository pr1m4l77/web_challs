# Doppelgänger

**Difficulty:** Easy | **Points:** 100 | **Category:** Web

---

## Overview

We're given access to an internal staff portal along with its full source code. The objective is to gain administrative access and retrieve the flag.

## Reconnaissance

Visiting the target, we're greeted with a clean login page — a standard internal portal with options to log in, register, or reset a password.

![Login page](screenshots/0-login.png)

Before poking at the app, let's try the obvious — default credentials. `admin:admin`, `admin:password`, `admin:admin123` — nothing works.

![Login failed](screenshots/01-login-failed.png)

No luck. Let's register a normal account and see what's inside.

After registering and logging in, we land on a dashboard that tells us we have "standard user privileges." Nothing interesting here — no upload, no settings, no hidden features. Just a welcome message and a logout link.

![Normal user dashboard](screenshots/02-dashboard-normal.png)

The dashboard is a dead end for a regular user. Time to look at what we actually have — the source code.

## Source Code Analysis

The app is PHP with SQLite. Small codebase, clean structure:

```
public/
├── login.php
├── register.php
├── forgot-password.php
├── reset.php
├── dashboard.php
└── logout.php
includes/
├── auth.php
└── db.php
```

### Where's the flag?

Starting from the goal and working backwards. In `dashboard.php`:

```php
$isAdmin = strtolower($user['username']) === 'admin';

if ($isAdmin):
    // show the flag
endif;
```

So we need to be logged in as `admin`. Can we just register as "admin"?

### Registration restrictions

In `register.php`, two checks block us:

```php
if (is_reserved_username($username)) {
    $error = 'That username is not available.';
} elseif (username_exists($pdo, $username)) {
    $error = 'That username is already taken.';
}
```

And `is_reserved_username()` in `auth.php`:

```php
const RESERVED_USERNAMES = ['admin', 'administrator', 'root'];

function is_reserved_username(string $username): bool {
    return in_array(strtolower(trim($username)), RESERVED_USERNAMES, true);
}
```

Plain `strtolower()` comparison. No way around it — "admin" is blocked at registration.

### Can we brute-force the admin password?

In `db.php`, the admin is seeded with a random 48-character hex password:

```php
$adminPassword = bin2hex(random_bytes(24));
```

That's not brute-forceable. We need another way.

### The password reset flow

This is where good methodology matters. When auditing code, **always compare how the same input is processed across different functions**. If two functions handle the same field differently, that gap is usually where the bug hides.

Let's look at `forgot-password.php`:

```php
if (is_reserved_username($username)) {
    $error = 'Self-service password reset is not available for this account.';
} else {
    $user = find_user_for_reset($pdo, $username);
    // ...
}
```

It blocks "admin" with the same reserved-name check. Let's try it on the live app to confirm:

![Reset blocked for admin](screenshots/03-reset-admin-blocked.png)

Blocked. Looks like a dead end... but let's look closer at `find_user_for_reset()`:

```php
function find_user_for_reset(PDO $pdo, string $username): ?array {
    $normalized = Normalizer::normalize(trim($username), Normalizer::FORM_KC);
    $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1');
    $stmt->execute([$normalized]);
    return $stmt->fetch() ?: null;
}
```

There it is. This function uses `Normalizer::FORM_KC` — **NFKC Unicode normalization** — before querying the database. But the reserved-name check in `is_reserved_username()` uses plain `strtolower()` with no normalization.

That's the bug.

### Understanding the vulnerability

NFKC normalization converts Unicode "compatibility equivalent" characters to their canonical forms. For example:

| Input | Unicode | NFKC Output |
|-------|---------|-------------|
| `ａ` | U+FF41 (Fullwidth Latin Small Letter A) | `a` |
| `ⅰ` | U+2170 (Small Roman Numeral One) | `i` |
| `ℕ` | U+2115 (Double-Struck Capital N) | `N` |

So if we use `ａdmin` (with a fullwidth `ａ`):
- `is_reserved_username("ａdmin")` → `strtolower("ａdmin")` → `"ａdmin"` → **not in the reserved list** → passes
- `find_user_for_reset("ａdmin")` → `Normalizer::FORM_KC("ａdmin")` → `"admin"` → **matches the real admin account** → generates a reset token

We can bypass the protection and reset the real admin's password.

## Exploitation

### Step 1 — Request a password reset for `ａdmin`

Using the fullwidth character `ａ` (U+FF41), we submit a password reset for `ａdmin`. The reserved-name check doesn't catch it, and NFKC normalization maps it to `admin` for the database lookup.

The reset link is generated:

![Reset bypass successful](screenshots/04-reset-bypass.png)

### Step 2 — Set a new password

We follow the reset link and set a new password for the admin account:

![Setting new password](screenshots/05-reset-password.png)

### Step 3 — Log in as admin

We log in with `admin` and our new password. The dashboard now shows administrative privileges and the flag:

![Flag captured](screenshots/06-flag.png)

## Flag

```
RPCTF{n0rm4l1z3_b4_u_4uth0r1z3}
```

## Key Takeaways

- **Always compare input handling across functions.** The same field (`username`) was processed two different ways — one with normalization, one without. That inconsistency was the entire vulnerability.
- **Unicode normalization is a real attack surface.** NFKC, NFKD, NFC, and NFD all transform characters differently. If your security check runs before normalization, it can be bypassed. The fix is to normalize first, then validate.
- **Don't trust that a "blocked" path is fully blocked.** The app correctly blocked resetting "admin" — but only for the ASCII version. The protection was incomplete because it didn't account for Unicode equivalents.

This class of vulnerability has been found in real-world applications, including [a well-known Django bug (CVE-2019-19844)](https://www.djangoproject.com/weblog/2019/dec/18/security-releases/) where NFKC normalization in the password reset flow allowed account takeover — the same pattern we exploited here.
