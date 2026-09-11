P4C        := p4c-bm2-ss
P4_SRC     := p4src/pluto.p4
P4_JSON    := p4src/pluto.json

.PHONY: build clean run run-benign-only run-attack-only

build: $(P4_JSON)

$(P4_JSON): $(P4_SRC)
	$(P4C) --p4v 16 $(P4_SRC) -o $(P4_JSON)

run: build
	sudo python3 topo.py

# Benign traffic only, whole run, attack never launches.
# Evaluate with: python3 evaluate.py --traffic-mode benign
run-benign-only: build
	sudo python3 topo.py --traffic-mode benign

# Attack traffic only, whole run, no benign background traffic.
# Evaluate with: python3 evaluate.py --traffic-mode attack
run-attack-only: build
	sudo python3 topo.py --traffic-mode attack

clean:
	rm -f $(P4_JSON) $(P4_JSON).p4i
	sudo mn -c 2>/dev/null || true
	rm -rf /tmp/bmv2_logs