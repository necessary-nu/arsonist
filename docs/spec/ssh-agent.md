# SSH signing with OpenBao

## SSH identities and requests

> [spec:ars:req:security.agent]
> The SSH agent MUST delegate signing to the key store. Its interface to the
> store MUST use a version and public key for identity lookup and raw request
> data for signing. The agent requires no private key material from the store.

> [spec:ars:def:security.agent.identity]
> The agent offers one Ed25519 public key. Its SSH identity comment is the
> transit mount and key name joined by a slash, followed by a space and
> `v<version>`. The public-key command emits the key and comment in OpenSSH
> authorized_keys format.

> [spec:ars:req:security.agent.versioned-signing]
> After outstanding initial key lookups have completed, requests MUST reuse
> the cached transit key version and public key, including after the store
> rotates to a newer key. A signing request MUST match the public key returned
> by its lookup and use that lookup's version. Successful requests return an
> Ed25519 signature over the request's data. Concurrent initial lookups may
> each fetch a key and replace the cache; first resolution is not atomic.

> [spec:ars:req:security.agent.refusals]
> The agent MUST refuse requests to remove all identities or lock the agent,
> and MUST continue answering supported requests on that connection.
> A key-store error during identity lookup or signing MUST produce an agent
> failure response.

> [spec:ars:sem:security.agent.listener-lifetime]
> Dropping an embedded Unix listener's serving handle stops new connections.
> Clients already connected can continue sending requests while the background
> runtime is alive.

## Transit and credentials

> [spec:ars:req:security.transit.platform-trust]
> The OpenBao HTTP client MUST configure TLS with the platform certificate
> verifier, so certificate validation uses the host's trust configuration.

> [spec:ars:req:security.transit]
> OpenBao transit requests MUST use the configured server's `/v1/` API and send
> the client token in `X-Vault-Token`. A successful HTTP 200 response supplies
> the JSON `data` field. HTTP 204 supplies a JSON null result.

> [spec:ars:req:security.transit.origin]
> The OpenBao address MUST parse as an absolute URI without user information.
> HTTPS requires a nonempty host. Cleartext HTTP is permitted only when the
> parsed host is exactly `127.0.0.1`, `localhost` or `::1`. AppRole credentials
> and `X-Vault-Token` MUST NOT be sent after an origin change or HTTPS
> downgrade; redirects MUST be disabled or restricted to the same HTTPS
> scheme, host and effective port.

> [spec:ars:syn:security.transit.address+1]
> The OpenBao address is an absolute `https` URL with a nonempty parsed host,
> or an absolute `http` URL whose parsed host is exactly `127.0.0.1`,
> `localhost` or `::1`. User information, a query or a fragment is invalid.
> Scheme and host checks operate on parsed URL fields rather than textual
> prefixes.

> [spec:ars:sem:security.transit.approle-lease]
> Each AppRole login reads `role_id` and `secret_id` from the configured JSON
> file. A successful login caches the client token. For a positive lease, the
> next request at or after two thirds of the lease triggers a fresh login.
> A missing or zero lease leaves the token cached until OpenBao refuses it.

> [spec:ars:req:security.transit.refused-token]
> On HTTP 403, an AppRole-authenticated transit request MUST log in again and
> retry once with the fresh token. A request using an explicitly supplied
> token MUST return the refusal on the first attempt.

> [spec:ars:req:security.transit.retry]
> A transit request, or the login it needs, that fails because the server's
> name was not looked up, the connection was not made or broke, the request
> timed out, or the answer was a 5xx MUST be made again at least once, and
> then with growing waits until it is answered or a new try would begin more
> than ten seconds after the first began. Every failed try that is followed
> by another MUST be logged. Any other answer, a certificate that does not
> verify, and an AppRole file that does not read MUST end the request
> without another try under this rule. A request waiting to try again MUST
> NOT hold up others.

> [spec:ars:req:security.transit.transit-key]
> Transit key lookup MUST require the `ed25519` type and a 32-byte public key
> decoded from the entry for `latest_version`. Signing MUST send the chosen
> `key_version` and base64-encoded request data. The returned signature MUST
> carry the matching `vault:v<version>:` prefix and decode to 64 bytes.
