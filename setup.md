# Bongani Corporate Industries — Deployment Guide

## What's in this package
```
bongani-site/
├── index.html              ← Homepage
├── shop.html               ← Storefront (products, cart, orders, RFQ, bookings)
├── admin.html              ← Admin panel (products, categories, orders, RFQ, bookings, blog, media, settings)
├── netlify.toml             ← Netlify config, redirects, security headers
├── package.json             ← Dependencies for the Netlify Function
└── netlify/
    └── functions/
        └── api.js           ← The entire backend — one serverless function, no PHP required
```

This is a genuine rebuild of the backend to actually work on Netlify. The previous
version of this project called PHP endpoints (`products.php`, `order.php`, etc.),
which Netlify cannot run. Everything now runs through `api.js` using **Netlify Blobs**
(Netlify's built-in database) — no external database, no PHP host, nothing else to set up.

---

## Step 1 — Deploy to Netlify via GitHub (required for the database)

This site has a backend that uses **Netlify Blobs** as its database. Netlify Blobs
only works when the site is deployed through Netlify's build pipeline. **Plain
drag-and-drop does NOT set up Blobs** — the admin login and image uploads will fail
with a database error. So deploy via GitHub (free, browser-only, no coding):

1. **Unzip** this package → you get a folder named `bongani-site`.
2. Create a free account at **github.com**. Click **+ → New repository**, name it
   (e.g. `bongani-site`), click **Create repository**.
3. On the new repo page, click the link **"uploading an existing file"**.
4. Open the `bongani-site` folder, select **everything inside it** (all files and the
   `netlify` folder) and **drag it into the upload box**. Click **Commit changes**.
5. Go to **app.netlify.com** and sign in (use **Sign in with GitHub** — easiest).
6. **Add new site → Import an existing project → Deploy with GitHub**, authorise,
   pick your repo. Leave settings at their defaults and click **Deploy**.
   Netlify runs `npm install` (installs the backend + mailer) and configures Blobs.
7. **Verify the backend is live:** open `https://YOUR-SITE.netlify.app/api/health`.
   You should see `{"ok":true,"blobs":true,...}`. If `blobs` is `true`, everything
   (login, uploads, orders) will work.

To update the site later: edit the files in your GitHub repo (or re-upload them) and
Netlify redeploys automatically.

## Step 2 — Sign in to the admin panel (nothing to configure)

The admin panel uses a real **username + password** login. Passwords are hashed
server-side with PBKDF2 (never stored in plain text, never sent to the browser),
and a successful login returns a signed, expiring session token.

On the very first deploy an admin account is **seeded automatically** — you don't
have to set anything:

- **Username:** `admin`
- **Password:** `Katta@1998#`

Just visit `/admin` and sign in. **Then immediately change it:** go to
**Settings → "Change login"**, enter your current password and a new one (and a new
username if you like), and save. Your credentials now live in the cloud database.

Optional: if you'd rather seed a *different* first account, set the environment
variables `BCI_ADMIN_USER` and `BCI_ADMIN_PASSWORD` in
**Site Settings → Environment Variables** *before* your first deploy. They only
take effect on first run; after that the account is managed from the panel.

Security notes:
- 5 wrong password attempts locks that username for 15 minutes.
- Sessions last 30 days; after that you simply sign in again.
- No password or token is written into any HTML/JS file, so nothing leaks via
  "View Source".

---

## Step 3 — Add your real product photos

Every product/category image was a broken link on the previous export (they pointed
to files that were never included). The site now shows clean emoji/icon placeholders
instead of broken image icons. To add real photos:

1. Log into `/admin`
2. Edit a product or category → use the image upload field → pick a photo
3. It uploads directly (stored as part of the product/category record — no separate
   file server needed) and appears immediately

---

## How data flows now

```
Admin Panel (any browser/device)
    ↓ saves products/categories/etc. (with your admin token)
Netlify Function (api.js)
    ↓ stores in Netlify Blobs
Cloud Database
    ↑ shop.html fetches on page load
Shop Page (any browser/device, worldwide)
```

- Everything you add/edit/delete in Admin is immediately live on the Shop — no waiting,
  no polling delay, no page reload needed in Admin (tables re-render instantly)
- Categories auto-seed with 16 sensible defaults the first time the site runs, so the
  shop isn't empty on day one — edit or delete any of them freely
- GET requests (reading products/categories/etc.) are public, as they need to be for
  the shop to display anything. Write requests (create/edit/delete) require your
  admin token

---

## Security fixes made in this rebuild

1. **Removed the exposed WhatsApp Green API token and SMTP credentials** that were
   baked in plain text into both `shop.html` and `admin.html` — visible to any visitor
   via "View Source." These now live only server-side.
2. **Removed the plaintext admin password** (`admin123`) that was sitting in the same
   way. Admin access is now a real username + password login: passwords are PBKDF2-hashed
   server-side, login issues a signed expiring session token, and every write is verified
   against it. Includes failed-login lockout and in-panel password change.
3. **Admin panel now actually requires login** — previously, the exported `admin.html`
   had no login screen at all; anyone with the URL saw the full dashboard.
4. **Settings API redacts secrets** — even the admin-facing settings endpoint masks
   sensitive fields (token, password) unless you're authenticated, so they're never
   sent to the browser as plain text.

## Other structural fixes made in this rebuild

1. **Removed the duplicate/conflicting CSS rule** that was silently fighting the
   homepage hero layout (`index.html`).
2. **Consolidated 8 near-duplicate image-upload functions** in `admin.html` into one
   shared, tested upload path.
3. **Admin tables now load live data** — previously every tab (Products, Orders,
   Categories, etc.) was a frozen snapshot from whenever the page was last exported;
   editing or deleting something never visibly updated the table. All six tabs now
   fetch and re-render from the live API.
4. **Fixed a product-edit bug** where the description field always appeared blank
   when editing an existing product (form read `description`, save wrote `desc`).
5. **Replaced the broken CSV export link** (pointed to a non-existent PHP file) with
   a working client-side CSV export.
6. **All 53 broken image references** (`/assets/uploads/prod_xxxxx.jpg`, pointing to
   files that don't exist) replaced with graceful emoji/icon fallbacks.

## Known limitations — worth knowing about

- **Blog** has no dedicated public post page yet; "Blog" links point to the in-page
  preview section on the shop. Individual post pages would need a new page built.
- **Email notifications** (SMTP) and **WhatsApp auto-notify** (Green API) settings
  exist in the admin form and are stored, but nothing currently *sends* using them —
  wiring that up requires adding an outbound email/WhatsApp call inside `api.js`
  (both are realistic additions if you want them next).
- **Netlify Blobs has no built-in admin UI** — the data lives entirely behind your
  Admin panel; there's no separate way to browse it from the Netlify dashboard.

---

## New in this version

**Automatic image compression.** Product/category image uploads now accept photos in
any common format straight from your PC and are automatically resized and compressed
to about 200KB at high quality (in your browser, before upload). No more broken or
oversized images. Animated GIFs and SVGs are left untouched.

**Product image magnifier.** Hovering over a product image in the shop's quick-view
zooms in (this was already built in — it simply needs products to have images, which
now works once uploads succeed).

**Order status management.** In Admin \u2192 Orders, each order has a status dropdown:
New \u2192 Paid \u2192 Processing \u2192 Shipped \u2192 Delivered (or Cancelled). Changes save instantly.

**Order emails to you (SMTP).** When a customer places an order (or sends a quote
request / booking), the details are emailed to you automatically. Set this up in
**Admin \u2192 Settings** (the email fields are already there):

- **Notify To** \u2014 the address that should receive orders.
- **SMTP Host / Port / Encryption / Username / Password / From Address** \u2014 your
  outgoing mail server details.

Important, honest notes on email:
- You must enter **real SMTP details** \u2014 there is no "just type your email + password"
  auto-setup, because mail providers don't allow that.
- **Gmail / Google Workspace:** host `smtp.gmail.com`, port `465`, encryption `SSL`,
  username = your full address, and password = a **16-character App Password** you
  generate at myaccount.google.com \u2192 Security \u2192 App passwords (your normal password
  will NOT work).
- **Your own domain mail (bonganinetworks.co.za):** use your host's SMTP settings.
  Note the default SMTP Host in the form (`mail.info@bonganinetworks.co.za`) looks
  wrong \u2014 it should usually be something like `mail.bonganinetworks.co.za`. Check with
  your mail provider.
- If SMTP isn't configured or a send fails, orders are still saved \u2014 email is
  best-effort and never blocks a sale. You'll always see every order in Admin \u2192 Orders.

**WhatsApp auto-notify** to you on each order requires a paid WhatsApp Business API
(Meta / Twilio / Green API) and is not wired to send automatically. The free,
working WhatsApp piece \u2014 customers tapping to chat you \u2014 is already in the shop.
