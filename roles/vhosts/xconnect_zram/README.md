# XConnect zram swap

This role configures the systemd zram generator for a node whose GitOps maintenance override explicitly declares zram. It requires the current zram swap to be provisioned and verified before first convergence. The role installs the generator and configures subsequent boots without resetting active swap. Repeated runs retain the active device. Rollback removes the generator configuration after independently verifying sufficient memory for draining swap. The caller loads the declared GitOps checkout and matches the local hostname.
