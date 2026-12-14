---
title: "Credential Injection"
---

This task shows how to use [HTTPRouteFilter][HTTPRouteFilter] to inject credentials into requests. It can be used to add
credentials such as Basic Authentication, JWTs, or API keys before the requests are sent to the backend service.

This is useful in scenarios where the backend service requires authentication or other credentials that are not provided
by the client. For example, you can use this feature to inject an access token into an API call to AWS.

Credentials can be injected at the HTTPRoute level or at the BackendRef level, allowing for fine-grained control over
which requests receive injected credentials.

The same [HTTPRouteFilter][HTTPRouteFilter] can also be referenced from a [GRPCRoute][] via an `extensionRef` filter, so
credentials can be injected into gRPC traffic in the same way. Note that, for a `GRPCRoute`, the filter is only supported
at the rule level; referencing it at the BackendRef level is not supported.

## Prerequisites

{{< boilerplate prerequisites >}}

## Exchange a caller's access token for a backend token

An order application signs Alice in through Keycloak and sends her access token in
`Authorization: Bearer …`. For browser traffic, the Gateway's OIDC filter can perform
the login and set the same header with `SecurityPolicy.spec.oidc.forwardAccessToken: true`.

For a read request, the Gateway sends Alice's access token as the [RFC 8693][exchange]
`subject_token` to the Keycloak token endpoint. The Gateway authenticates itself
separately as `order-exchanger` using a token for the **Gateway Pod's ServiceAccount**.
Keycloak returns a new access token for `inventory-service`. Envoy replaces the
Authorization header and the inventory service checks the new token for
`inventory:read`. A reservation needs `inventory:reserve` instead.

### Gateway administrator

The administrator registers the OAuth client on the [EnvoyProxy][] used by the
Gateway or GatewayClass. Restrict write access to these resources, including
Gateway-level overrides. Anyone who controls the registration can choose where
the Gateway sends subject tokens and its own credentials.

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: order-proxy
  namespace: envoy-gateway-system
spec:
  tokenExchangeClients:
    - name: order-exchanger
      tokenEndpoint: https://sso.example.org/realms/orders/protocol/openid-connect/token
      issuer: https://sso.example.org/realms/orders
      clientID: order-exchanger
      clientAuthentication:
        method: kubernetes_service_account
      allowedRequests:
        - namespace: order
          audience: inventory-service
          scopes: [inventory:read, inventory:reserve]
```

A single `allowedRequests` entry must cover the filter's namespace, the exact
audience and every requested scope. Separate entries for read and reserve prevent a
filter from combining both permissions. The authorization server still decides
whether the caller and Gateway client may request that access. Restrict who can
configure routes and backends in each allowed namespace.

### Route owner

Each [HTTPRouteFilter][] selects a registration by name. Token exchange requires
`overwrite: true` and uses only the Authorization header. A static `valueRef` and
`tokenExchange` are mutually exclusive.

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: HTTPRouteFilter
metadata:
  name: inventory-read
  namespace: order
spec:
  credentialInjection:
    overwrite: true
    credential:
      tokenExchange:
        clientRef:
          name: order-exchanger
        audience: inventory-service
        scopes: [inventory:read]
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: HTTPRouteFilter
metadata:
  name: inventory-reserve
  namespace: order
spec:
  credentialInjection:
    overwrite: true
    credential:
      tokenExchange:
        clientRef:
          name: order-exchanger
        audience: inventory-service
        scopes: [inventory:reserve]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: inventory
  namespace: order
spec:
  parentRefs:
    - name: order-gateway
  rules:
    - matches:
        - method: GET
          path: { type: PathPrefix, value: /inventory }
      filters:
        - type: ExtensionRef
          extensionRef:
            group: gateway.envoyproxy.io
            kind: HTTPRouteFilter
            name: inventory-read
      backendRefs:
        - name: inventory
          port: 8080
    - matches:
        - method: POST
          path: { type: Exact, value: /inventory/reservations }
      backendRefs:
        - name: inventory
          port: 8080
          filters:
            - type: ExtensionRef
              extensionRef:
                group: gateway.envoyproxy.io
                kind: HTTPRouteFilter
                name: inventory-reserve
```

Envoy exchanges once per matching request. With weighted backends, the selected
backend's filter takes precedence. A backend without a token exchange filter
inherits the rule's exchange, if present. A failed exchange never falls back to
another registration or the original bearer token. Avoid conflicting Authorization
header changes and request mirroring on these routes.

### Client authentication and rotation

The Gateway requires an explicit `clientAuthentication.method`. Secret references
use `clientAuthentication.secretRef.name` in the namespace of the EnvoyProxy that
registered the client.

| Method | What authenticates the Gateway |
| --- | --- |
| `client_secret_basic` | The Secret's `client-secret` and client ID sent with HTTP Basic authentication. |
| `client_secret_post` | The same credentials in the form body. |
| `private_key_jwt` | A fresh signed assertion using the Secret's PEM `private-key` and optional `key-id`. RSA keys of at least 2048 bits use RS256 and P-256 keys use ES256. |
| `tls_client_auth` | The Secret's `tls.crt` and `tls.key`. The server checks the client certificate chain and registered identity. |
| `self_signed_tls_client_auth` | A self-signed certificate and key in the same fields. The server must recognize the registered certificate. |
| `kubernetes_service_account` | A projected token for the Gateway Pod. The server must trust the cluster's issuer and map the Gateway ServiceAccount subject to the client. |
| `spiffe_jwt_svid` | A JWT-SVID fetched from the SPIFFE Workload API for the registered Gateway SPIFFE ID. |
| `none` | No client authentication. Only usable when the authorization server explicitly allows unauthenticated exchange. |

The three JWT methods use the authorization server's `issuer` as the sole client
assertion audience. The backend `audience` belongs to the requested access token.
For SPIFFE, the [SPIFFE CSI driver][spire] supplies the local Workload API socket.
An example `clientAuthentication` for a Gateway running as `order-gateway` follows.

```yaml
clientAuthentication:
  method: spiffe_jwt_svid
  spiffeID: spiffe://example.org/ns/envoy-gateway-system/sa/order-gateway
  assertionType: jwt-spiffe
```

Choose `jwt-spiffe` or `jwt-bearer` to match the provider's expected assertion type.
For [Keycloak][keycloak], the SPIFFE provider uses `jwt-spiffe`. The provider's
maximum assertion lifetime must accommodate the JWT-SVIDs minted by SPIRE.
The server must validate the asserted identity, signature, expiry and audience.

On Kubernetes, a registered client adds a native `token-exchange` sidecar to the
managed Gateway Pod. It uses the same Envoy Gateway image as the shutdown manager.
Envoy calls it over a Pod-local Unix socket using gRPC external authorization after
authentication and authorization. Only the sidecar mounts the exchange-specific
ServiceAccount projection and SPIFFE socket. It rereads the kubelet-managed token
or requests a JWT-SVID for each exchange. The control plane watches long-lived
Secrets and distributes replacements over SDS. The issuer or credential manager
owns renewal of client secrets, keys and certificates.

The HTTPS endpoint must be trusted by the sidecar's system trust store. Redirects
are disabled. Each request has a ten-second exchange deadline. Responses must
contain a bearer access token and the RFC 8693 access-token `issued_token_type`.
If the server returns `scope`, it may only include requested scopes. Missing or
ambiguous bearer credentials, rejected requests, unavailable credentials and invalid
token responses stop the request before it reaches the backend.

[exchange]: https://www.rfc-editor.org/rfc/rfc8693.html
[EnvoyProxy]: ../../../api/extension_types#envoyproxy
[spire]: ../backend-mtls-spire/
[keycloak]: https://www.keycloak.org/docs/latest/server_admin/index.html#_client_authentication


## Configuration

To inject credentials into requests, you need to create a [HTTPRouteFilter][HTTPRouteFilter] resource that defines the
credentials to be injected. The filter can be applied to an [HTTPRoute][HTTPRoute] or a [BackendRef][BackendRef] resource.

### Create a Secret with the Credential that you want to inject into requests

Create a secret with the credential you want to inject into requests. The secret should contain the credential in a field
named `credential`.

You can use any type of credential, such as a JWT token, Basic Authentication credentials, an API key,
or a custom credential. In this example, we will use a JWT token as the credential to be injected into requests.

```shell
TOKEN=$(curl https://raw.githubusercontent.com/envoyproxy/gateway/main/examples/kubernetes/jwt/test.jwt -s)
kubectl create secret generic jwt-credential --from-literal=credential=" Bearer $TOKEN"
```

### Create a HTTPRouteFilter

Create a `HTTPRouteFilter` resource that injects the JWT token into requests.

By default, the credentials will be injected into the `Authorization` header. You can also inject credentials into other
headers by specifying the `header` field in the `credentialInjection` section of the `HTTPRouteFilter`.

If the `Authorization` header or the specified header already exists in the request, the credentials won't be injected
unless you set `overwrite` to `true`.

{{< tabpane text=true >}}
{{% tab header="Apply from stdin" %}}

```shell
cat <<EOF | kubectl apply -f -
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: HTTPRouteFilter
metadata:
  name: credential-injection
spec:
  credentialInjection:
    overwrite: true
    credential:
      valueRef:
        name: jwt-credential
EOF
```

{{% /tab %}}
{{% tab header="Apply from file" %}}
Save and apply the following resource to your cluster:

```yaml
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: HTTPRouteFilter
metadata:
  name: credential-injection
spec:
  credentialInjection:
    overwrite: true
    credential:
      valueRef:
        name: jwt-credential
```

{{% /tab %}}
{{< /tabpane >}}

### Injecting Credentials into HTTPRoute

To inject the credentials at the [HTTPRoute][HTTPRoute] level, you need to reference the `HTTPRouteFilter` in the `filters`
section of the `HTTPRoute` resource. The credentials will be injected into all requests that match the route.

{{< tabpane text=true >}}
{{% tab header="Apply from stdin" %}}

```shell
cat <<EOF | kubectl apply -f -
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: backend
spec:
  hostnames:
  - www.example.com
  parentRefs:
  - group: gateway.networking.k8s.io
    kind: Gateway
    name: eg
  rules:
  - backendRefs:
    - group: ""
      kind: Service
      name: backend
      port: 3000
    filters:
    - type: ExtensionRef
      extensionRef:
        group: gateway.envoyproxy.io
        kind: HTTPRouteFilter
        name: jwt-credential
EOF
```

{{% /tab %}}
{{% tab header="Apply from file" %}}
Save and apply the following resource to your cluster:

```yaml
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: backend
spec:
  hostnames:
  - www.example.com
  parentRefs:
  - group: gateway.networking.k8s.io
    kind: Gateway
    name: eg
  rules:
  - backendRefs:
    - group: ""
      kind: Service
      name: backend
      port: 3000
    filters:
    - type: ExtensionRef
      extensionRef:
        group: gateway.envoyproxy.io
        kind: HTTPRouteFilter
        name: jwt-credential
```

{{% /tab %}}
{{< /tabpane >}}

### Injecting Credentials into BackendRef
To inject the credentials at the [BackendRef][BackendRef] level, you need to reference the `HTTPRouteFilter` in the
`filters` section of the `BackendRef` resource. The credentials will be injected into all requests that are sent to that
backend.

{{< tabpane text=true >}}
{{% tab header="Apply from stdin" %}}

```shell
cat <<EOF | kubectl apply -f -
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: backend
spec:
  hostnames:
  - www.example.com
  parentRefs:
  - group: gateway.networking.k8s.io
    kind: Gateway
    name: eg
  rules:
  - backendRefs:
    - group: ""
      kind: Service
      name: backend
      port: 3000
      filters:
      - type: ExtensionRef
        extensionRef:
          group: gateway.envoyproxy.io
          kind: HTTPRouteFilter
          name: credential-injection
EOF
```

{{% /tab %}}
{{% tab header="Apply from file" %}}
Save and apply the following resource to your cluster:

```yaml
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: backend
spec:
  hostnames:
  - www.example.com
  parentRefs:
  - group: gateway.networking.k8s.io
    kind: Gateway
    name: eg
  rules:
  - backendRefs:
    - group: ""
      kind: Service
      name: backend
      port: 3000
      filters:
      - type: ExtensionRef
        extensionRef:
          group: gateway.envoyproxy.io
          kind: HTTPRouteFilter
          name: credential-injection
```

{{% /tab %}}
{{< /tabpane >}}

## Testing

Send a request to the backend service without `Authentication` header:

```shell
curl -kv -H "Host: www.example.com" "http://${GATEWAY_HOST}/"
```

You should see the Authorization header with the JWT token in the echoed request headers in the response, indicating
that the token was successfully injected into the request.

```shell

"Authorization": [
   "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.NHVaYe26MbtOYhSKkoKYdFVomg4i8ZJd8_-RU8VNbftc4TSMb4bXP3l3YlNWACwyXPGffz5aXHc6lty1Y2t4SWRqGteragsVdZufDn5BlnJl9pdR_kdVFUsra2rWKEofkZeIC4yWytE58sMIihvo9H1ScmmVwBcQP6XETqYd0aSHp1gOa9RdUPDvoXQ5oqygTqVtxaDr6wUFKrKItgBMzWIdNZ6y7O9E0DhEPTbE9rfBo6KTFsHAZnMg4k68CDp2woYIaXbmYTWcvbzIuHO7_37GT79XdIwkm95QJ7hYC9RiwrV7mesbY4PAahERJawntho0my942XheVLmGwLMBkQ"
  ],

```

## Clean-Up

Follow the steps from the [Quickstart](../../quickstart) to uninstall Envoy Gateway and the example manifest.

Delete the SecurityPolicy and the secret

```shell
kubectl delete httproutefilter/credential-injection
kubectl delete secret/jwt-credential
```

## Next Steps

Check out the [Developer Guide](/community/develop) to get involved in the project.

[HTTPRoute]: https://gateway-api.sigs.k8s.io/reference/api-types/httproute/
[GRPCRoute]: https://gateway-api.sigs.k8s.io/reference/api-types/grpcroute/
[BackendRef]: {{<gateway-api-spec>}}#httpbackendref
[HTTPRouteFilter]: ../../../api/extension_types#httproutefilter
