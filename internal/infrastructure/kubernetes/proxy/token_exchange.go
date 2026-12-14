// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package proxy

import (
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	"github.com/envoyproxy/gateway/internal/apihelpers"
	"github.com/envoyproxy/gateway/internal/envoygateway/config"
	"github.com/envoyproxy/gateway/internal/infrastructure/kubernetes/resource"
	"github.com/envoyproxy/gateway/internal/tokenexchange"
	"github.com/envoyproxy/gateway/internal/xds/bootstrap"
)

const (
	exchangeSocketVolume   = "token-exchange"
	exchangeIdentityVolume = "token-exchange-identity"
	exchangeSPIFFEVolume   = "token-exchange-spiffe"
)

func exchangeVolumes(clients []egv1a1.TokenExchangeClient) []corev1.Volume {
	volumes := []corev1.Volume{{Name: exchangeSocketVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	var projections []corev1.VolumeProjection
	issuers := map[string]bool{}
	spiffe := false
	for i := range clients {
		c := &clients[i]
		switch c.ClientAuthentication.Method {
		case tokenexchange.Kubernetes:
			if issuers[c.Issuer] || c.Issuer == "" {
				continue
			}
			issuers[c.Issuer] = true
			projections = append(projections, corev1.VolumeProjection{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Path:              tokenexchange.TokenFilename(c.Issuer),
				Audience:          c.Issuer,
				ExpirationSeconds: new(int64(600)),
			}})
		case tokenexchange.SPIFFE:
			spiffe = true
		}
	}
	if len(projections) > 0 {
		volumes = append(volumes, corev1.Volume{
			Name:         exchangeIdentityVolume,
			VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: projections}},
		})
	}
	if spiffe {
		volumes = append(volumes, corev1.Volume{
			Name:         exchangeSPIFFEVolume,
			VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "csi.spiffe.io", ReadOnly: new(true)}},
		})
	}
	return volumes
}

// Use a native sidecar so exchange remains available while Envoy drains.
func (r *ResourceRender) expectedInitContainers(existing []corev1.Container) []corev1.Container {
	infra := r.infra
	if infra.Config == nil || len(infra.Config.Spec.TokenExchangeClients) == 0 {
		return existing
	}
	address := fmt.Sprintf("%s.%s.svc.%s:%d", config.EnvoyGatewayServiceName, r.ControllerNamespace(), r.DNSDomain, bootstrap.DefaultXdsServerPort)
	image := expectedShutdownManagerImage(r.ShutdownManager)
	gatewayNamespaceMode := r.GatewayNamespaceMode
	mounts := []corev1.VolumeMount{{Name: "certs", MountPath: "/certs", ReadOnly: true}}
	cluster := infra.Name
	if gatewayNamespaceMode {
		cluster = fmt.Sprintf("%s/%s", infra.Namespace, infra.Name)
		mounts = append(mounts, corev1.VolumeMount{Name: "sa-token", MountPath: "/var/run/secrets/token", ReadOnly: true})
	}
	volumes := exchangeVolumes(infra.Config.Spec.TokenExchangeClients)
	for i := range volumes {
		v := &volumes[i]
		switch v.Name {
		case exchangeSocketVolume:
			mounts = append(mounts, corev1.VolumeMount{Name: v.Name, MountPath: tokenexchange.SocketDirectory})
		case exchangeIdentityVolume:
			mounts = append(mounts, corev1.VolumeMount{Name: v.Name, MountPath: tokenexchange.TokenDirectory, ReadOnly: true})
		case exchangeSPIFFEVolume:
			mounts = append(mounts, corev1.VolumeMount{Name: v.Name, MountPath: tokenexchange.SPIFFEDirectory, ReadOnly: true})
		}
	}
	args := []string{"envoy", "token-exchange", "--service-node", "$(" + envoyPodEnvVar + ")", "--service-cluster", cluster, "--sds-address", address}
	if gatewayNamespaceMode {
		args = append(args, "--gateway-namespace-mode")
	}
	sc := resource.DefaultSecurityContext()
	sc.RunAsGroup = new(int64(65532))
	sc.RunAsUser = new(int64(65532))
	return append(slices.Clone(existing), corev1.Container{
		RestartPolicy:   new(corev1.ContainerRestartPolicyAlways),
		Name:            "token-exchange",
		Image:           image,
		ImagePullPolicy: corev1.PullIfNotPresent,
		Command:         []string{"envoy-gateway"},
		Args:            args,
		Env:             expectedContainerEnv(nil),
		VolumeMounts:    mounts,
		SecurityContext: sc,
		Resources:       *apihelpers.DefaultShutdownManagerContainerResourceRequirements(),
	})
}
