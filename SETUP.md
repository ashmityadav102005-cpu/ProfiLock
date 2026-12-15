> Security note: install with `pip install -r requirements.txt -c constraints.txt`, set `PROFILOCK_ENV=production` with keys from a secrets manager for any shared deployment, and follow DEPLOYMENT_SECURITY_CHECKLIST.md. The demo account `profi1001` is no longer created unless `PROFILOCK_DEMO_USER_PASSWORD` is set.

# ProfiLock WhatsApp setup and deployment

ProfiLock keeps the active banking screen protected and records one incident per continuous additional-face episode. Each record has a user ID, banking session ID, UTC timestamp, face count and an encrypted JPEG when capture succeeds. Two seconds of usable frames without the additional face rearm the detector. The default two-minute per-user WhatsApp cooldown suppresses repeat messages while keeping each incident in the Security Center.

## 1. Install or upgrade ProfiLock

1. Use Python 3.12 or newer. Extract the update to a project directory. For an existing installation, stop the old application, back up its private data, and replace the application files from this bundle.
2. Retain the existing `data/profilock.db` and `data/secret.key` together. If the old app used `PROFILOCK_DATA_DIR` or `PROFILOCK_KEY`, keep those settings. The database update adds tables on first launch. A legacy `novabank.db` filename is migrated to `profilock.db` when it is the only database present. Fresh installs create their own database and keys.
3. In a PowerShell terminal at the project root, install dependencies and create the local environment file.

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   Copy-Item .env.example .env
   ```

4. Load the environment into each terminal before launching a process. Use one `NAME=value` entry per line, with plain unquoted values. The loader treats the values as text and preserves equals signs in credentials.

   ```powershell
   Get-Content -LiteralPath .env | ForEach-Object {
       if ($_ -match '^\s*([A-Z][A-Z0-9_]*)=(.*)$') {
           [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2].Trim(), 'Process')
       }
   }
   ```

5. Start Streamlit using the command below and open [http://127.0.0.1:8501](http://127.0.0.1:8501). The default configuration enables local detection and recording while WhatsApp setup is pending.

   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
   ```

The app uses the camera attached to the host running Streamlit, with one camera owner at a time. Set `PROFILOCK_CAMERA` to the host's camera index if needed. For local use, the same PC runs Streamlit, the camera and the alert service.

## 2. Configure your Meta accounts and sender

1. Sign in to the Meta App Dashboard and select **Create App**. Enter the app name and contact email, choose **Connect with customers through WhatsApp**, and select your business portfolio or create one. Open the app's **Quickstart** and choose **Test the API** to reach **API Setup**. Connect or select the WhatsApp Business Account (WABA), also called a Messaging account in the dashboard. [Meta Cloud API quickstart](https://developers.facebook.com/documentation/business-messaging/whatsapp/get-started)
2. In **API Setup**, click **Generate access token** for the short sandbox test and copy it into `META_WHATSAPP_ACCESS_TOKEN` in the test environment. Under **From**, select Meta's test sender. Under **To**, add a test recipient and complete Meta's verification prompt for that recipient. Send the dashboard's `hello_world` test message to confirm the sender works. Copy the **Phone number ID** into `META_WHATSAPP_PHONE_NUMBER_ID` and the **WhatsApp Business Account ID** into `META_WHATSAPP_WABA_ID`. Set `META_WHATSAPP_BUSINESS_NUMBER` to the display number in international format with a leading `+`. Test credentials and allowlisted numbers belong in a separate test environment. [Meta Cloud API quickstart](https://developers.facebook.com/documentation/business-messaging/whatsapp/get-started)
3. For production, open **WhatsApp Manager → Phone numbers → Add phone number**, select the production WABA and follow the wizard for the business display name and the number. Complete the SMS or voice ownership check, set the six-digit two-step verification PIN, and confirm registration is **Connected**. If Meta directs you to register via API, use the official Phone Number Registration endpoint with the same phone number ID and PIN. Replace the test WABA ID, phone number ID and display number in your production environment with the production values. Recipients link their numbers again after a sender change. [Meta phone registration](https://developers.facebook.com/documentation/business-messaging/whatsapp/business-phone-numbers/registration)
4. Review **Business Settings → Security Center → Business verification** and the app's publishing requirements. If Meta shows **Start verification**, confirm the legal business name and address, provide the requested supporting documents, choose a verification method and submit. Complete any display-name or billing prompts for the production WABA. In the app dashboard, choose **Publish** or switch **App Mode** to **Live** when Meta lists this as a production requirement. An app accessing only its own business data can use standard permissions. Apps serving other businesses must follow Meta App Review and Advanced Access requirements. [Meta business verification](https://www.facebook.com/business/help/2058515294227817) · [Meta permissions](https://developers.facebook.com/documentation/business-messaging/whatsapp/permissions)
5. In **Business Settings → Users → System users**, select **Add** and create a system user. Select it, choose **Assign assets**, and assign your Meta app and production WhatsApp Business Account. Give it the permissions needed to manage that WABA. Choose **Generate token**, select your app, choose a lifetime suitable for production, and grant `whatsapp_business_messaging` and `whatsapp_business_management`. Keep the generated token in `META_WHATSAPP_ACCESS_TOKEN`. Use the temporary API Setup token only for a short sandbox test. Meta's business portfolio setup may also prompt for `business_management` when you manage portfolio assets. [Meta system-user token setup](https://developers.facebook.com/documentation/business-messaging/whatsapp/get-started) · [Meta permissions](https://developers.facebook.com/documentation/business-messaging/whatsapp/permissions)
6. In the app dashboard, open **App settings → Basic → App secret → Show**. Set the displayed value as `META_APP_SECRET`. Choose a random webhook verification string and set it as `META_WHATSAPP_WEBHOOK_VERIFY_TOKEN`. The same string goes into Meta's webhook form. Generate it with the command below. Use a supported Graph version for `META_WHATSAPP_GRAPH_VERSION`. The sample uses `v25.0`. [Meta webhook verification](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/create-webhook-endpoint) · [Graph API versions](https://developers.facebook.com/docs/graph-api/changelog/versions/)

   ```powershell
   .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

## 3. Get the alert templates approved

1. In **WhatsApp Manager**, select the WABA used by the sender and open **Message templates → Manage templates → Create template**. Choose **Utility**, use the name `profilock_security_alert` and select **English (US)**. Leave the header, buttons and variables empty. Paste the body below, submit the template, and wait for its approved or active status. Copy the exact name and language code to `META_WHATSAPP_TEXT_TEMPLATE` and `META_WHATSAPP_TEMPLATE_LANGUAGE`. [Meta utility templates](https://developers.facebook.com/documentation/business-messaging/whatsapp/templates/utility-templates/utility-templates)

   > ProfiLock detected an additional face during your active banking session. Open ProfiLock and go to Security Center to review this activity.

2. For snapshots, create a second **Utility** template named `profilock_security_alert_image` in the same language. Select **Image** as the header format, use an innocuous sample JPEG you have permission to upload, and use the same body without variables. Submit it and wait for approval before setting `META_WHATSAPP_IMAGE_TEMPLATE` to its exact name. An empty value enables text alerts. The live attachment uses a JPEG uploaded to Meta by media ID. [Meta template media headers](https://developers.facebook.com/documentation/business-messaging/whatsapp/templates/template-media) · [Meta media limits](https://developers.facebook.com/documentation/business-messaging/whatsapp/business-phone-numbers/media)

## 4. Deploy the alert service and register its webhook

1. Set `PROFILOCK_DATA_DIR` to the same private, persistent directory in Streamlit and the companion service. Use a local disk or attached volume with SQLite file locking and put both processes on the same host. Grant the service identity access to this directory and protect it from web access. For production, supply a separate Fernet key as `PROFILOCK_SNAPSHOT_KEY`. Generate it once, save it in your environment secret store, and keep it with encrypted backup material through your normal secret recovery process. When upgrading from a generated `data/snapshot.key`, use its existing value if you move it to the environment. Keeping the same face key preserves enrolled users.

   ```powershell
   .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode('ascii'))"
   ```

2. Run the alert service in a second terminal with the same configuration. It processes the SQLite queue independently of browser activity and removes expired snapshots.

   ```powershell
   .\.venv\Scripts\python.exe alert_service.py --host 127.0.0.1 --port 8000
   ```

   From a separate terminal, confirm the service responds with `ok`.

   ```powershell
   Invoke-RestMethod http://127.0.0.1:8000/healthz
   ```

3. Route public HTTPS for `/webhooks/whatsapp` to port 8000. For example, point your public DNS record at a host running Caddy and use the following Caddyfile. Replace the sample hostname. Make TCP 443 reachable and allow certificate issuance for your proxy. Keep the query string and headers intact for Meta. Access logs should omit the webhook query, which contains the verification string during setup.

   ```caddyfile
   alerts.example.com {
       @meta path /webhooks/whatsapp
       handle @meta {
           reverse_proxy 127.0.0.1:8000
       }
       handle {
           respond 404
       }
   }
   ```

4. Once the sender credentials, IDs, templates and public route are ready, set `PROFILOCK_WHATSAPP_ENABLED=true`. Reload the environment and restart both processes. In the app dashboard, open **Use cases → Connect with customers through WhatsApp → Customize → Configuration**. Older apps use **WhatsApp → Configuration**. In the webhook section choose **Edit** or **Configure**, enter the callback URL (for example, `https://alerts.example.com/webhooks/whatsapp`) and the verification string, and click **Verify and save**. In **Manage webhook fields**, subscribe to **messages**. This field carries incoming messages and outgoing message statuses. [Meta webhook setup](https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/overview)
5. Subscribe the Meta app to the WABA with the same token used by the service. Run the PowerShell below with the environment loaded. Confirm the POST returns `success: true` and the GET lists your app. When using the sandbox and production, perform this subscription separately for each WABA. [Meta WABA subscribed apps API](https://developers.facebook.com/documentation/business-messaging/whatsapp/reference/whatsapp-business-account/subscribed-apps-api)

   ```powershell
   $graphRoot = "https://graph.facebook.com/$env:META_WHATSAPP_GRAPH_VERSION"
   $subscribedApps = "$graphRoot/$env:META_WHATSAPP_WABA_ID/subscribed_apps"
   $graphHeaders = @{ Authorization = "Bearer $env:META_WHATSAPP_ACCESS_TOKEN" }
   Invoke-RestMethod -Method Post -Uri $subscribedApps -Headers $graphHeaders
   Invoke-RestMethod -Method Get -Uri $subscribedApps -Headers $graphHeaders
   ```

6. Run the two Python commands under your service supervisor or Windows scheduled tasks with restart-on-failure and the same environment. Run Streamlit as an identity with webcam access. On Linux, install with `python3 -m venv .venv` and `.venv/bin/python -m pip install -r requirements.txt`, use a protected `EnvironmentFile=` for both systemd services and replace the PowerShell Python path with `.venv/bin/python`. Allow the companion outbound HTTPS to `graph.facebook.com`. Back up the SQLite database using SQLite's backup mechanism or stop both processes before taking a file-level backup.

## 5. Run tests and verify delivery

1. Run the automated suite from the project root. It uses temporary SQLite databases, simulated Graph API responses and signed webhook payloads. No Meta setup is required for this command.

   ```powershell
   .\.venv\Scripts\python.exe -m unittest discover -s tests -v
   ```

2. For a local camera test, register a test account and enroll its face. Sign in and pass liveness. With a consenting test participant, have an additional face enter view while a banking page is open. Open **Security Center** and check that the event has its timestamp and a **Stored** snapshot when the camera captured it. Keep both faces visible and confirm the same episode creates one row. Have the participant step out for at least two seconds, then repeat and check that a new row appears. The cooldown can suppress a second WhatsApp message even when a new incident is recorded.
3. For a live Meta test, use an approved template and an allowlisted recipient in the Meta sandbox or a controlled production test account. In ProfiLock, open **Settings → WhatsApp security alerts**, enter the account's WhatsApp number, select alert consent and choose **Start WhatsApp verification**. Use **Open WhatsApp to verify** and send the exact code from that number. If WhatsApp hides the number behind a username, complete the extra contact-sharing prompt from the business in WhatsApp. The Settings page should show the verified number's last four digits. [Meta business-scoped user IDs and contact sharing](https://developers.facebook.com/documentation/business-messaging/whatsapp/business-scoped-user-ids)
4. Trigger a new incident and confirm receipt on the test phone. Check the status in **Security Center**. Repeat with snapshot sharing enabled and the approved image template configured to verify image delivery. Wait out the cooldown between sends or set it to `0` in an isolated test environment. Reply **STOP** to the business number or use **Disconnect WhatsApp** in ProfiLock and verify that a subsequent incident stays local. A signed Meta number-change notice also requires the user to link their number again. [Meta opt-in and opt-out guidance](https://developers.facebook.com/documentation/business-messaging/whatsapp/getting-opt-in)

### Status and operations

| Security Center status | Meaning |
| --- | --- |
| Queued, Preparing or Retry scheduled | The event is in the durable queue and can be handled by a restarted service. |
| Accepted by Meta | The API returned a WhatsApp message ID for the submission. |
| Held by Meta for quality review | The API returned a message ID and reported template pacing. |
| Sent by Meta | Meta sent a signed `sent` update. |
| Delivered or Read | A signed webhook for the message confirmed delivery or a read receipt. |
| Awaiting confirmation | The submission outcome was ambiguous. The alert waits for a matching Meta status so another send cannot duplicate it. |
| Failed, Expired or Cancelled | The provider rejected the request, the retry limit or deadline was reached, or the linked recipient opted out before sending. |

If alerts stay queued, check that the companion is running against the same database. If they remain accepted, test the public webhook route, the **messages** field subscription and the WABA subscription. For failures, inspect the incident's `last_error` in SQLite. Codes prefixed with `meta_` are Meta error codes, such as `meta_190` for an invalid access token. [Meta error codes](https://developers.facebook.com/documentation/business-messaging/whatsapp/support/error-codes)

`PROFILOCK_SNAPSHOT_RETENTION_DAYS` defaults to seven days. Expiry removes the encrypted image from the live database while retaining the incident and its delivery history. The companion checks expiry every minute, including when WhatsApp is disabled. Apply retention independently to backups and copies already shared with Meta. Media and number sharing require their respective user choices. Use the configured cooldown, attempt limit and alert lifetime in `.env.example` to tune delivery behavior. Changes to the environment take effect on restart.
