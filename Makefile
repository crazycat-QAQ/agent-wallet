# Repository-level entry points. Go commands run in the walletd module.
.PHONY: build test vet race fmt fmt-check check fuzz cross-build inventory security-scan vectors-check hd-vectors-check evm-reference-check

build test vet race fmt fmt-check check fuzz cross-build inventory security-scan vectors-check hd-vectors-check evm-reference-check:
	$(MAKE) -C walletd $@
