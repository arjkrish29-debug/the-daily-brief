# The Daily Brief

A responsive news membership app with account signup and login, a subscriber-only live news edition, and Stripe subscription checkout.

## Run locally

1. For sandbox checkout, use Stripe test mode values (`sk_test_...` and a test Payment Link or recurring Price ID). Use the test card `4242 4242 4242 4242`, any future expiry, and any 3 digit CVC.
2. For real charges, switch to Stripe Live mode and use a live secret key (`sk_live_...`) and a live recurring Price ID. Deploy to a public HTTPS host and set `APP_URL` to that address. Never put a secret key in browser code, GitHub, or a public repository.
3. Start the server with `node server.js`. Keep the key, Price ID, and optional Payment Link in the same Stripe mode. The app verifies checkout before unlocking member news.

```sh
node server.js
```

When using a Price ID, checkout is created by the server. Stripe returns to `APP_URL` after checkout, and the app verifies the completed session before unlocking the account. A Payment Link can be used instead for a simpler checkout flow.

For reliable account linking if a customer closes the redirect, configure a live Stripe webhook endpoint and set its signing secret as `STRIPE_WEBHOOK_SECRET`:

```sh
stripe listen --forward-to localhost:3000/api/stripe/webhook
```

For deployed use, add a Stripe webhook endpoint for `/api/stripe/webhook` and subscribe it to `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, and `customer.subscription.deleted`. Enable Stripe's customer billing portal in the Dashboard so members can manage or cancel their plans.

## Access and accounts

- Signup and login use scrypt password hashing, persistent local account records in `accounts.json`, and signed HttpOnly session cookies.
- News headlines and story text are served only by authenticated endpoints after the server confirms the account's Stripe subscription is active or trialing.
- Checkout is created server-side and tied to the signed-in account. Stripe's secret key never goes to browser code.
- Members can manage billing through Stripe's hosted customer portal. The account screen has a Cancel plan now button for active members; it immediately cancels the Stripe subscription and ends member access after the customer confirms.
- Webhook signatures are verified with a five-minute timestamp window. Subscription access is checked with Stripe when news is requested, so cancellation or expiration removes access.

## Live news

- The server reads NPR headline RSS feeds for top stories, world, business, technology, science, and health, plus current headlines from Al Jazeera, The Guardian's world feed, and CBC News.
- It fetches on startup and refreshes every five minutes while running. Open pages re-fetch the edition every five minutes and when returning to a tab after that window.
- Visitors can read 9 stories free without signing in: the 3 newest stories from today and 6 recent stories from earlier days. Subscribers receive the full feed. Story details stay in The Daily Brief and show the feed summary plus brief category-level context and follow-up points; the app does not reproduce full source articles. Cards and briefings credit the original publisher.
- If the app is stopped or the feed is temporarily unavailable, no refresh happens until the server is running and can reach the feed again.

Before accepting real customers, complete Stripe's live account activation and confirm the source feed's terms are suitable for commercial use. This app's local account database is suitable only for a small demo; use a managed database, password reset and email verification, abuse controls, and monitoring for a public launch.
