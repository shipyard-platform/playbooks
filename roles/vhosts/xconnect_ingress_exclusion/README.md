# XConnect ingress exclusivity

This role removes the Caddy package from an XConnect proxy host when its GitOps maintenance policy declares Caddy absent and exactly one alternate ingress, HAProxy or Fluxgate, is active. It stops installed Caddy units before removing the package. Debian package configuration is retained because the existing Xray runtime may reference TLS files in /etc/caddy/tls. Before changing ingress ownership, update the declaration and validate the alternate listener. Rollback requires reinstalling the package and restoring its service configuration from the host backup.
