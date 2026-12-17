# Lima Setup for Apple Silicon

This section explains how to create an Ubuntu VM on Apple silicon Macs, install Falco and Docker in it, deploy the TraceJoin rules, and connect the VM to your Mac. This is the setup the [live telemetry and Gate 1](../README.md#live-telemetry-and-gate-1) path needs. For how your Mac, the VM and the sandbox containers fit together, see [Where each piece runs](../README.md#where-each-piece-runs).

If you are unsure what processor your Apple machine is running, you can find out by clicking the Apple icon in the upper left and choosing "About this Mac". The first item listed, **Chip**, tells you what silicon you're running on.

**Tested with:** Lima 2.2.1, Ubuntu 26.04 (arm64) with kernel 7.0.0-48, Falco 0.45.2, and Docker 29.10.2 with Compose 5.6.0. Falco 0.45.0 doesn't start on that kernel (its modern eBPF probe fails the kernel's verifier), so use 0.45.1 or later. Docker before 29.10.1 has a bug on recent Ubuntu releases: processes in the same container can't signal each other, so `kill`, `pkill` and `timeout` fail inside sandboxes ([fix](https://github.com/moby/moby/pull/54271)). Use 29.10.1 or later.

**Status:** these steps were checked against a working VM and its install history, but haven't been run start to finish on a clean VM yet. The Falco steps are adapted from the [Falco docs](https://falco.org/docs/).

## Prerequisites

Install Homebrew according to the project's documentation. The VM is set up to mount nothing from your Mac (see [Protect your Mac](#protect-your-mac)), so files go into it by piping them through `limactl shell`.

## Create the VM

Run these on your Mac.

1.  **Install Lima**
    Use Homebrew to install Lima.
    ```bash
    brew install lima
    ```

2.  **Create an Ubuntu VM with Lima**
    The `--set` line forwards the VM's Docker socket to your Mac and nothing else: no ports opened in the VM appear on your Mac. `--mount-none` keeps your home folder out of the VM (Lima mounts it by default). Keep the name `falco-quickstart`, because `inspect_sandbox/scripts/06_join_telemetry.py` reads Falco's log from a VM with that name.
    ```bash
    limactl start --name=falco-quickstart --mount-none --cpus 8 --memory 12 \
      --set '.portForwards = [{"guestSocket":"/var/run/docker.sock","hostSocket":"{{.Dir}}/sock/docker.sock"},{"guestIP":"127.0.0.1","guestPortRange":[1,65535],"ignore":true},{"guestIP":"0.0.0.0","guestPortRange":[1,65535],"ignore":true},{"guestIP":"::","guestPortRange":[1,65535],"ignore":true}]' \
      template:ubuntu-lts
    ```
    If you made the VM before these settings, stop it and apply them with `limactl edit falco-quickstart --mount-none --cpus 8 --memory 12 --set '<the same portForwards>'`.

3.  **Shell into the Ubuntu VM**
    Once the VM is started, shell into it to begin the Falco installation.
    ```bash
    limactl shell falco-quickstart
    ```

---

## Install Falco

Run these inside the VM.

### Set up the package repository

1.  **Add the Falco repository key.**
    ```bash
    curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \
    sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
    ```

2.  **Add the Falco repository.**
    ```bash
    sudo bash -c 'cat << EOF > /etc/apt/sources.list.d/falcosecurity.list
    deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main
    EOF'
    ```

3.  **Read the repository contents.**
    ```bash
    sudo apt-get update -y
    ```

### Install dialog

Install `dialog`, which is used by the Falco installer.
```bash
sudo apt-get install -y dialog
```

### Install Falco

1.  **Install the latest Falco version.**
    ```bash
    sudo apt-get install -y falco
    ```

2.  **Configure the Driver**
    When prompted, choose the **Modern eBPF** option. This will enable the usage of the modern eBPF-based driver.

3.  **Configure Automatic Updates**
    When prompted, choose **Yes**. This option allows Falco to update its rules automatically.

4.  **Wait for completion**
    Wait for the Falco installation to complete - this should only take a few minutes.

### Verify Falco is running

Make sure the Falco service is running. The output should say `Active: active (running)`.
```bash
sudo systemctl status falco-modern-bpf.service
```

### See Falco in action

There is a Falco rule designed to trigger whenever someone accesses a sensitive file (such as `/etc/shadow`). Trigger it, then look for a `Sensitive file opened for reading` warning in the system log:

```bash
sudo cat /etc/shadow > /dev/null
sudo journalctl _COMM=falco -p warning
```

---

## Install Docker

Run these inside the VM. They install Docker from its own repository, not Ubuntu's `docker.io` package.

1.  **Add the Docker repository key.**
    ```bash
    sudo install -m 0755 -d /etc/apt/keyrings
    sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    sudo chmod a+r /etc/apt/keyrings/docker.asc
    ```

2.  **Add the Docker repository.**
    ```bash
    sudo tee /etc/apt/sources.list.d/docker.sources > /dev/null <<EOF
    Types: deb
    URIs: https://download.docker.com/linux/ubuntu
    Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
    Components: stable
    Architectures: $(dpkg --print-architecture)
    Signed-By: /etc/apt/keyrings/docker.asc
    EOF
    ```

3.  **Install Docker.**
    ```bash
    sudo apt-get update -y
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    ```

4.  **Give your user access to Docker, then leave the VM.**
    ```bash
    sudo usermod -aG docker "$USER"
    exit
    ```

5.  **Restart the VM from your Mac**, so the socket forward picks up the new group.
    ```bash
    limactl stop falco-quickstart
    limactl start falco-quickstart
    ```

---

## Connect your Mac to Docker

Run these on your Mac. You don't need Docker Desktop.

1.  **Install the Docker client, Compose and Buildx.**
    Buildx makes builds use BuildKit. Without it the client falls back to Docker's old builder, which can't build Dockerfiles that use newer syntax, such as `COPY <<EOF` (BashArena's tasks do).
    ```bash
    brew install docker docker-compose docker-buildx
    ```

2.  **Tell Docker where Compose is.** Add this key to `~/.docker/config.json`, creating the file if it doesn't exist.
    ```json
    {
      "cliPluginsExtraDirs": ["/opt/homebrew/lib/docker/cli-plugins"]
    }
    ```

3.  **Point the client at the VM.**
    ```bash
    docker context create lima-falco --docker "host=unix://$HOME/.lima/falco-quickstart/sock/docker.sock"
    docker context use lima-falco
    ```

4.  **Check the connection.** `docker version` should show both a Client and a Server section.
    ```bash
    docker version
    docker compose version
    ```

---

## Protect your Mac

The agents in these sandboxes run code you didn't write. If one ever broke out of its container, it would have root in the VM. Three settings keep that from reaching your Mac:

- **No mounts.** By default Lima mounts your home folder into the VM, which would let root in the VM read your SSH keys, tokens and API keys. `--mount-none` (above) removes it.
- **No port forwarding.** By default a port opened in the VM appears on your Mac's localhost. The `portForwards` rules above forward only the Docker socket.
- **A firewall in the VM** ([`vm_firewall.sh`](vm_firewall.sh)). Lima's network maps 192.168.5.2 to your Mac, including services that listen only on its localhost, and the VM can reach your home network through it. The firewall blocks the VM and every container from your Mac (except DNS) and from private networks. It also blocks every container from services on the VM, and keeps containers on compose networks off the internet entirely. Image builds keep internet access. The script's header explains each rule.

Install the firewall from the repo root on your Mac, check it, then make it apply at every boot:

```bash
limactl shell falco-quickstart sudo sh -c \
  'cat > /usr/local/sbin/tracejoin-firewall && chmod 755 /usr/local/sbin/tracejoin-firewall' \
  < lima_setup/vm_firewall.sh
limactl shell falco-quickstart sudo tracejoin-firewall apply     # gone after a reboot, if anything breaks
limactl shell falco-quickstart curl -s -m 4 https://example.com -o /dev/null -w '%{http_code}\n'   # 200
limactl shell falco-quickstart curl -s -m 4 http://192.168.5.2:22 || echo blocked                  # blocked
limactl shell falco-quickstart sudo tracejoin-firewall enable    # applied at every boot from now on
```

`tracejoin-firewall status` shows the rules, and `tracejoin-firewall disable` removes them.

---

## Deploy the TraceJoin rules

From the repo root on your Mac. The VM mounts nothing from your Mac, so each file is piped in:

```bash
limactl shell falco-quickstart sudo mkdir -p /etc/falco/rules.d /etc/falco/config.d /var/log/falco
limactl shell falco-quickstart sudo tee /etc/falco/rules.d/tracejoin_rules.yaml > /dev/null < detections/tracejoin_rules.yaml
limactl shell falco-quickstart sudo tee /etc/falco/config.d/tracejoin-output.yaml > /dev/null < detections/falco-output.yaml
limactl shell falco-quickstart sudo falco --validate /etc/falco/rules.d/tracejoin_rules.yaml
limactl shell falco-quickstart sudo systemctl restart falco-modern-bpf
```

The validate step should report `"successful":true`. Repeat this section whenever either file changes.

You can now run Gate 1 from the [main README](../README.md#live-telemetry-and-gate-1).

---

## Everyday use

- Start the VM before a live run with `limactl start falco-quickstart`, and stop it with `limactl stop falco-quickstart`. Docker and Falco start with the VM.
- Sleeping your Mac pauses the VM, so Falco's timestamps fall behind. You don't need to correct this: the join measures the offset for each run.
- Stop the VM when you aren't running evals.
- Ubuntu installs kernel updates on its own, and they take effect at the next reboot. If Falco then fails to start (`systemctl status falco-modern-bpf`), update it: `sudo apt-get update && sudo apt-get install --only-upgrade falco`.

## Cleanup

### Remove the Lima virtual machine

If you wish to remove the Lima virtual machine and its Docker context:

```bash
docker context use default
docker context rm lima-falco
limactl delete falco-quickstart --force
```
