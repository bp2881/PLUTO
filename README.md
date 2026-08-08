# PLUTO LDoS Attack Defense — Setup Guide (Ubuntu)

Tested on Ubuntu 20.04 and 22.04.

---

## 1. System dependencies

```bash
sudo apt update
sudo apt install -y \
  build-essential curl git \
  libssl-dev zlib1g-dev libbz2-dev libreadline-dev \
  libsqlite3-dev libncursesw5-dev xz-utils tk-dev \
  libxml2-dev libxmlsec1-dev libffi-dev liblzma-dev \
  iperf iperf3 iputils-ping \
  openvswitch-switch openvswitch-testcontroller
```

---

## 2. Install pyenv

```bash
curl https://pyenv.run | bash
```

Add to `~/.bashrc` (or `~/.zshrc`):

```bash
export PYENV_ROOT="$HOME/.pyenv"
export PATH="$PYENV_ROOT/bin:$PATH"
eval "$(pyenv init -)"
eval "$(pyenv virtualenv-init -)"
```

Reload the shell:

```bash
exec "$SHELL"
```

---

## 3. Install Python 3.10 via pyenv

```bash
pyenv install 3.10.14
pyenv virtualenv 3.10.14 pluto-env
```

---

## 4. Clone and enter the project

```bash
git clone <your-repo-url> pluto
cd pluto
```

Or if you have the zip:

```bash
unzip pluto_thresshold_fixed2.zip
cd pluto_thresshold_fixed2
```

Activate the virtualenv for this directory:

```bash
pyenv local pluto-env
```

This writes a `.python-version` file so `pluto-env` activates automatically whenever you enter the directory.

---

## 5. Install Python dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 6. Install Mininet

Mininet requires its own install script — don't use the apt package, it's outdated.

```bash
git clone https://github.com/mininet/mininet
cd mininet
git checkout 2.3.1b4
util/install.sh -nv
cd ..
```

The `-nv` flags install Mininet and Open vSwitch only, skipping the full NOX/POX controller stack. The script will ask for your sudo password.

---

## 7. Install the P4 compiler (p4c)

```bash
# Add the P4 apt repository
source /etc/os-release
echo "deb http://download.opensuse.org/repositories/home:/p4lang/xUbuntu_${VERSION_ID}/ /" \
  | sudo tee /etc/apt/sources.list.d/home:p4lang.list
curl -fsSL "https://download.opensuse.org/repositories/home:/p4lang/xUbuntu_${VERSION_ID}/Release.key" \
  | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/home_p4lang.gpg > /dev/null
sudo apt update
sudo apt install -y p4lang-p4c
```

Verify:

```bash
p4c-bm2-ss --version
```

---

## 8. Build the P4 dataplane

```bash
make build
```

This compiles `p4src/pluto.p4` into `p4src/pluto.json` using `p4c-bm2-ss`.

---

## 9. Train the model (skip if using the pre-trained `.pkl`)

A pre-trained `pluto_best_model.pkl` is included. If you want to retrain:

```bash
python ml_train.py
python save_model.py
```

---

## 10. Run the simulation

```bash
sudo env PATH="$PATH" PYENV_ROOT="$PYENV_ROOT" \
  python topo.py
```

The `sudo env PATH=...` wrapper is needed because `sudo` drops pyenv from `PATH` by default. Alternatively, use the full path to the virtualenv's Python:

```bash
sudo "$HOME/.pyenv/versions/pluto-env/bin/python" topo.py
```

---

## 11. Evaluate results

After the simulation finishes, run the evaluator:

```bash
python evaluate.py \
  --monitor /tmp/pluto_monitor.log \
  --attacker /tmp/attacker.log \
  --metrics-dir /tmp/pluto_metrics \
  --out eval_results
```

The `--iperf` flag defaults to `/tmp/iperf_h2.log`. If that file doesn't exist, `evaluate.py` will automatically find any `iperf_h*.log` in `/tmp`.

Output plots and the summary report are written to `eval_results/`.

---

## Cleanup

```bash
make clean
```

This removes the compiled P4 JSON and clears any leftover Mininet state (`sudo mn -c`).