{ pkgs ? import <nixpkgs> {} }:
	pkgs.mkShell {
		nativeBuildInputs = with pkgs.buildPackages; [ openssl pkg-config ];
		# mkShell sets CC/CXX/AR/PKG_CONFIG*, which C build scripts (aws-lc-sys, ring, …)
		# fingerprint; a separate target dir stops rebuilds when switching shells.
		shellHook = ''
			export CARGO_TARGET_DIR="$PWD/target/nix-shell"
			# cargo-llvm-cov (release.sh): the LLVM rustc was built with
			export LLVM_COV=${pkgs.rustc.llvmPackages.llvm}/bin/llvm-cov
			export LLVM_PROFDATA=${pkgs.rustc.llvmPackages.llvm}/bin/llvm-profdata
		'';
	}

# vim: ts=4
