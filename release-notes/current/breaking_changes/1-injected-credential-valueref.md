Changed the Go field `InjectedCredential.ValueRef` to a pointer to
`gwapiv1.SecretObjectReference` so it can be omitted when using token exchange.
Existing Kubernetes manifests for static credential injection are unchanged.
