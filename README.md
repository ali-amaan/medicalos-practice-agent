# MedicalOS Practice Agent

Practice workflow automation for primary care. This public repository contains registration information, a public brand logo, and standalone Practice Fusion sandbox onboarding scripts. It is not a dashboard, production environment, or patient record store.

## Registration

- App name: MedicalOS Practice Agent
- Type: System
- Client: Confidential
- Scope format: SMART v2
- Home and additional info: https://ali-amaan.github.io/medicalos-practice-agent/
- Logo: https://ali-amaan.github.io/medicalos-practice-agent/logo.svg
- Draft data-use/privacy notice: https://ali-amaan.github.io/medicalos-practice-agent/privacy.html
- JWKS: https://ali-amaan.github.io/medicalos-practice-agent/.well-known/jwks.json — **not ready until the public key is generated and published.**
- Launch URL: blank
- Initial scopes: `system/Patient.rs system/Coverage.rs`. Request additional supported read scopes only when justified and approved.

GitHub Pages publishes `main /docs` (no Jekyll processing). The URL above is not proof of app approval.

## Create the sandbox signing key

On a practice-approved private Mac/Linux terminal, clone this repository and run:

```sh
git clone https://github.com/ali-amaan/medicalos-practice-agent.git
cd medicalos-practice-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/pf_auth.py self-test
python scripts/pf_auth.py keygen --execute
```

Enter and confirm an encryption passphrase privately. The script creates an encrypted 3072-bit RSA private key outside the checkout, at `~/.medicalos-practice-agent/practice-fusion-sandbox.pem`, and only the public JWKS in `docs/.well-known/jwks.json`. Securely back up the encrypted private key and store its passphrase separately in the practice-approved secret store. This key is sandbox-only; never reuse it for live patient access. Do not create it in ChatGPT, a shared environment, or a public CI runner.

Publish ONLY the public key:

```sh
git add docs/.well-known/jwks.json
git diff --cached --name-only
git commit -m "Publish Practice Fusion sandbox public key"
git push
```

Verify the exact JWKS HTTPS URL returns the expected JSON, with public RSA fields only: kty, kid, use, alg, n, e. Do not submit a placeholder key or a URL that is not publicly reachable. Do not overwrite an existing key; coordinate rotation with Practice Fusion, publish authorized new public keys, and retire/revoke old credentials as directed by the vendor.

## Sandbox connection test

```sh
python scripts/pf_auth.py metadata --execute
```

After Practice Fusion issues a sandbox client ID, confirms the JWKS, approves the scopes and authorizes your sandbox app, configure `PF_SANDBOX_CLIENT_ID` via approved environment management and set `PF_SANDBOX_APPROVED=YES` only after approval. Run `python scripts/pf_auth.py token-check --execute`. Enter the encryption passphrase locally. The script verifies the published public key matches the private key and acquires a sandbox token with a fresh RS384 client assertion. It emits only redacted success flags and never accesses patient resources, prints tokens, or calls production endpoints. No writes or appointment scheduling through Practice Fusion FHIR.

Documentation: [FHIR API](https://www.practicefusion.com/fhir/api-specifications/) and [FHIR sandbox](https://www.practicefusion.com/fhir/api-specifications/sandbox-documentation/).

## Privacy and scope

The public privacy notice is a development-stage draft; it requires practice review before production. Do not put keys, credentials, PHI, logs, or private workflow implementation in this repository. Patient data processing and production credentials remain prohibited until vendor authorization, practice-approved runtime and applicable safeguards are in place.
