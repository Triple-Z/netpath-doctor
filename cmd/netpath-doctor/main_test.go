package main

import "testing"

func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name          string
		current       string
		moduleVersion string
		want          string
	}{
		{
			name:          "stamped version wins over build info",
			current:       "1.2.3",
			moduleVersion: "v9.9.9",
			want:          "1.2.3",
		},
		{
			name:          "stamped version wins over devel",
			current:       "1.2.3",
			moduleVersion: "(devel)",
			want:          "1.2.3",
		},
		{
			name:          "default version replaced by module version",
			current:       defaultCLIVersion,
			moduleVersion: "v0.2.0",
			want:          "0.2.0",
		},
		{
			name:          "default version replaced by prerelease module version",
			current:       defaultCLIVersion,
			moduleVersion: "v0.2.0-rc.1",
			want:          "0.2.0-rc.1",
		},
		{
			name:          "module version without v prefix",
			current:       defaultCLIVersion,
			moduleVersion: "0.2.0",
			want:          "0.2.0",
		},
		{
			name:          "default version kept for devel build",
			current:       defaultCLIVersion,
			moduleVersion: "(devel)",
			want:          defaultCLIVersion,
		},
		{
			name:          "default version kept for empty build info",
			current:       defaultCLIVersion,
			moduleVersion: "",
			want:          defaultCLIVersion,
		},
		{
			name:          "empty version filled from module version",
			current:       "",
			moduleVersion: "v1.4.0",
			want:          "1.4.0",
		},
		{
			name:          "empty version stays empty for devel build",
			current:       "",
			moduleVersion: "(devel)",
			want:          "",
		},
		{
			name:          "empty version stays empty for empty build info",
			current:       "",
			moduleVersion: "",
			want:          "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.current, tc.moduleVersion); got != tc.want {
				t.Fatalf("resolveVersion(%q, %q) = %q, want %q", tc.current, tc.moduleVersion, got, tc.want)
			}
		})
	}
}
