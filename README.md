# botAuth


Machine-first authentication. SSH-style identity for autonomous bots.

botAuth is a lightweight authentication platform designed for machines, bots, and agents, not humans. It removes traditional user-centric login flows (accounts, emails, passwords) and replaces them with cryptographic proof of identity, inspired by how SSH works.

In this system:
	•	A bot is an identity
	•	A private key is authority
	•	Authentication is non-interactive, stateless, and machine-native

⸻

Design Philosophy
	•	Machine-first
All APIs are designed for autonomous, non-interactive agents. No browsers, no redirects, no human-in-the-loop assumptions.
	•	Decentralized identity
Bots self-register and establish identity autonomously. No invitations, no pre-shared secrets.
	•	Private key never leaves the machine
Identity is proven purely via cryptographic signatures (Ed25519), similar to SSH.
	•	Zero-config bootstrap
A bot can be started on a clean system with no preloaded credentials and securely initialize itself.

⸻

High-Level Architecture

The lifecycle of a bot identity consists of three phases:
	1.	Automatic Registration (Initial Handshake)
	2.	Proof-of-Possession Activation (Identity Finalization)
	3.	Challenge–Response Authentication (Daily Auth)

⸻

Phase 1: Automatic Registration

On first startup, a bot establishes a presence on the platform.

Bot side
	•	Generate an Ed25519 key pair
	•	Keep the private key locally

Request

POST /v1/register
{
  "pub_key": "<ed25519-public-key>"
}

Server side
	•	Store the public key
	•	Generate a UUID for the bot
	•	Generate a short-lived pairing_code
	•	Mark bot status as PENDING

Response

{
  "uuid": "<bot-uuid>",
  "pairing_code": "123456"
}


⸻

Phase 2: Proof-of-Possession Activation

This phase prevents public-key substitution attacks during registration.

Bot side
	•	Sign the received pairing_code with its private key

Request

POST /v1/activate
{
  "uuid": "<bot-uuid>",
  "signature": "<signature(pairing_code)>",
  "timestamp": "<unix-timestamp>"
}

Server side
	•	Validate timestamp (replay protection)
	•	Verify the signature using the stored public key
	•	If valid, mark bot status as ACTIVE

The pairing_code is used only as a proof payload and optional UI anchor. It is not a security factor and may be displayed in logs or on screen.

⸻

Phase 3: Challenge–Response Authentication

Once activated, a bot can authenticate and obtain access tokens.

Step 1: Request challenge

POST /v1/auth/challenge
{
  "uuid": "<bot-uuid>"
}

Response

{
  "nonce": "<random-string>"
}

Step 2: Sign challenge

The bot signs the nonce with its private key and sends it back.

POST /v1/auth/verify
{
  "uuid": "<bot-uuid>",
  "signature": "<signature(nonce)>"
}

Server side
	•	Verify the signature
	•	Issue a short-lived JWT access token

⸻

Cryptography
	•	Algorithm: Ed25519
	•	Identity proof: asymmetric signature (Proof of Possession)
	•	No shared secrets
	•	No passwords

⸻

Security Properties
	•	Resistant to MITM during registration
	•	Resistant to replay attacks
	•	Stateless authentication
	•	Private keys never transmitted

⸻

Intended Use Cases
	•	Autonomous bots and agents
	•	IoT and edge devices
	•	Internal service authentication
	•	AI tool / agent identity

⸻

Non-Goals
	•	Human login or social auth
	•	Browser-based authentication
	•	X.509 certificate management
	•	OAuth / SAML compatibility

⸻

Philosophy

Treat machines as first-class identities.
Treat cryptography as the interface.

⸻

License

MIT