# Sourced (". scripts/ci/go-setup.sh") by rust-fips-check's before_script so Go is on PATH
# for aws-lc-fips-sys's FIPS module build (pinned by sha256, inside the build dir).
if ! command -v go >/dev/null 2>&1; then
  case "$(uname -s)-$(uname -m)" in
    Linux-aarch64|Linux-arm64)
      _go_file="go1.27.5.linux-arm64.tar.gz"
      _go_sha256="6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb"
      ;;
    Linux-x86_64|Linux-amd64)
      _go_file="go1.27.5.linux-amd64.tar.gz"
      _go_sha256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
      ;;
    *)
      echo "unsupported platform for Go setup: $(uname -s)-$(uname -m)" >&2
      return 1
      ;;
  esac
  _go_dir="${CI_PROJECT_DIR:-$PWD}/.go"
  if [ ! -x "$_go_dir/go/bin/go" ]; then
    _go_tgz="$_go_dir/$_go_file"
    mkdir -p "$_go_dir"
    curl -fsSL -m 600 --proto =https --retry 3 -o "$_go_tgz" "https://go.dev/dl/$_go_file" || return 1
    printf '%s  %s\n' "$_go_sha256" "$_go_tgz" | sha256sum -c - || { rm -f "$_go_tgz"; return 1; }
    tar -xzf "$_go_tgz" -C "$_go_dir" || { rm -f "$_go_tgz"; return 1; }
    rm -f "$_go_tgz"
  fi
  export PATH="$_go_dir/go/bin:$PATH"
  unset _go_file _go_sha256 _go_dir _go_tgz
fi
