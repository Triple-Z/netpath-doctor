package linuxparse

import "testing"

func TestParseFdinfoIff(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "tun descriptor",
			in:   "pos:\t0\nflags:\t02\nmnt_id:\t15\nino:\t1234\niff:\ttun0\n",
			want: "tun0",
		},
		{
			name: "spaces instead of tabs",
			in:   "pos: 0\nflags: 02\niff:   utun7  \n",
			want: "utun7",
		},
		{
			name: "carriage returns",
			in:   "pos:\t0\r\niff:\twg-mullvad\r\n",
			want: "wg-mullvad",
		},
		{
			name: "no iff line at all",
			in:   "pos:\t0\nflags:\t02\nmnt_id:\t15\nino:\t1234\n",
			want: "",
		},
		{
			name: "detached device prints nothing",
			in:   "",
			want: "",
		},
		{
			name: "a different key that merely contains iff",
			in:   "pos:\t0\nsniff:\tnot-an-interface\n",
			want: "",
		},
		{
			name: "empty interface name",
			in:   "iff:\t\n",
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseFdinfoIff(tc.in); got != tc.want {
				t.Fatalf("ParseFdinfoIff(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
