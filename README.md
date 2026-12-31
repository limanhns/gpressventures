# Printing press dashboard

The Python server handles sign-in and saves shared dashboard data in Cloud Firestore.
Netlify serves the static dashboard and proxies its authenticated requests to Render.

## Set up Firebase
1. In Firebase Console, confirm Cloud Firestore is enabled for project
   `global-press-ventures`.
2. Open **Firestore Database > Rules** and publish the contents of `firestore.rules`.
   The server uses the Admin SDK, which bypasses these client rules.
3. In **Project settings > Service accounts**, create a private key for a service
   account. Give that account the **Cloud Datastore User** IAM role if needed.
   Never paste the private key in chat or commit it to source control.
4. Copy `.env.example` to `.env` and put the downloaded JSON key file beside
   `server.py` as `service-account.json`. The `.gitignore` excludes that file.
5. Install Python 3.9+ and the server dependency with `py -3 -m pip install -r requirements.txt`.
   Start locally with `py -3 server.py` and open http://localhost:8000.

## Move existing data from Supabase
Run the migration before starting the new Render service, while Firestore is otherwise
empty. A Supabase secret key was exposed in terminal output during this work: rotate
that key first, then temporarily set `SUPABASE_URL` and the replacement
`SUPABASE_SECRET_KEY` in local `.env`, alongside the Firebase service-account file.
Run `py -3 migrate_supabase_to_firebase.py`. It copies users (including password
hashes), dashboard state, and audit records. Active sessions are not copied, so everyone
signs in again. The old Supabase data is not deleted.

After confirming the migration, remove the temporary Supabase credentials from `.env`
and revoke the replacement migration key too.

## First sign-in
Username `English@123456`, password `English@123456`. You must choose a new password at once.
The username stays the same. Do this before anyone else can reach the server.

## Roles
| Role | Can do |
|---|---|
| admin | everything, including stock, machinery, budget, users, backup and import |
| staff | view and change shared work tabs; existing order changes/deletions require admin approval; stock, machinery and budget are admin-only |
| viewer | view shared work tabs; nothing is saved; stock, machinery and budget are admin-only |

## Profile changes

The Profile tab shows each signed-in user's username and role. Admins can update their
own username or password after confirming their current password. Staff and viewers must
submit username or password changes for admin approval; password requests store only a
password hash. Approving a password request signs that user out so they can sign in with
the new password. Non-admin users completing the required first password change submit
it for approval from the password page.

## Order change approvals

Staff can request edits or deletion from the Orders tab. New orders are added immediately,
but a request locks its existing order until an admin approves or rejects it. A pending
request does not change order details or stock. Approved edits apply together with any
needed stock adjustment; approved deletions return reserved stock. Rejected requests
leave the order and stock unchanged and unlock the order.

## Budget periods

Enter each category's planned budget and actual spending as monthly amounts. The Budget
tab can display daily, weekly, monthly, or yearly equivalents. It converts yearly as
monthly × 12, weekly as yearly ÷ 52, and daily as yearly ÷ 365; actual spending uses
the same conversions. Only the monthly source amounts are saved.

## Order material usage

Set each stock item's unit before linking it to an order. Enter banner stock in square
feet: a 6 ft × 200 ft roll is 1,200 sq ft. An admin adding a 6 ft × 20 ft banner order
will see that it uses 120 sq ft and leaves 1,080 sq ft (for one banner). Banner orders
deduct stock as soon as they are added. If stock is insufficient, the order is still
accepted and the stock count shows the shortage as a negative amount. Removing a
stock-tracked order restores its material. For other products, select a stock item and
enter the material used per product; quantity is applied automatically. Existing stock
items have no unit until one is set, and banner quantities must be entered as square feet.

## Bring over data from an old local dashboard
On the computer and browser where you use the old dashboard, open it, press F12, choose
Console, type `copy(localStorage.getItem("office"))` and press Enter. In the new server
go to **Manage users > Data**, paste, and press **Import**.

## Deploy the server to Render
1. Push this project to a Git repository. Confirm `.env` and `service-account.json` are
   not committed.
2. In Render, choose **New > Blueprint**, connect the repository, and apply `render.yaml`.
   Render checks `/healthz` to confirm that the web process is responding.
3. When prompted, set `FIREBASE_SERVICE_ACCOUNT_JSON` to the contents of the private
   service-account JSON file. Keep this value in Render's secret environment settings.
   `FIREBASE_PROJECT_ID` is already set in the Blueprint.
4. Deploy and wait for the service to start. Copy its `https://....onrender.com` address.

## Deploy the frontend to Netlify
1. Make sure the Render URL in `frontend/netlify.toml` and
   `frontend/netlify-dist/_redirects` matches your backend service.
2. In Netlify, choose **Add new site > Import an existing project** and select the same
   repository. Netlify reads `netlify.toml`, copies `dashboard.html` to its static
   publish directory, and proxies API, sign-in, password, and admin routes to Render.
3. If uploading manually, upload `index.html`, `_redirects`, and `_headers` from
   `frontend/netlify-dist`.
4. Deploy. Add your custom domain under **Domain management** and follow Netlify's DNS
   instructions. Use the Netlify domain for normal app access.

The Firebase web-app config (including its API key) is not used by this server-rendered
frontend. The Render service uses the private service-account key instead. Render's free
service may sleep when idle, so its first request after inactivity can be slow.

## Locked out
Run `py -3 server.py reset-admin`. It restores the default login for that account.

## Keep safe
- Never commit `.env` or a service-account JSON file. The service-account key grants
  backend access to Firestore.
- The Firestore rules intentionally deny direct client reads and writes.
- Download a backup regularly from Manage users.
