#!/usr/bin/zsh

# Trilium reads its data directory (document.db, config.ini, logs...) from this variable
export TRILIUM_DATA_DIR="/opt/tools/triliumnext/data"
# Password set by "configure" and used by "backup" to talk to the Trilium API (override with TRILIUM_PASSWORD if it was changed)
TRILIUM_PASSWORD="${TRILIUM_PASSWORD:-exegol4thewin}"

# Function to get config values from config.ini
function get_config_values() {
  HOST=$(awk -F '=' '/^host=/ {print $2}' /opt/tools/triliumnext/data/config.ini)
  PORT=$(awk -F '=' '/^port=/ {print $2}' /opt/tools/triliumnext/data/config.ini)

  if [[ -z "$PORT" ]]; then
    echo "Could not find port in config.ini"
    exit 1
  fi
}

# Function to kill the Trilium process (the one listening on the configured port, or any leftover of the bundled Node.js)
function kill_app() {
  local pids
  pids=$(lsof -Pi :"$PORT" -sTCP:LISTEN -t 2>/dev/null)
  [[ -n "$pids" ]] && kill -SIGINT ${=pids} 2>/dev/null
  pkill -SIGINT -f "/opt/tools/triliumnext/node/bin/node" 2>/dev/null
}

# Function to start the application, an optional host overrides the one of config.ini for this run (e.g. 0.0.0.0)
function start_app() {
  get_config_values
  if [[ -n "$1" ]]; then
    # Allowed: loopback, 0.0.0.0, or the IPv4 address of an interface whose state is UP
    local -aU allowed_hosts=(localhost 127.0.0.1 0.0.0.0 ${=$(ip -4 -br addr show 2>/dev/null | awk '$2 == "UP" || $2 == "UNKNOWN" {for (i = 3; i <= NF; i++) {split($i, a, "/"); print a[1]}}')})
    if [[ ! " ${allowed_hosts[*]} " == *" $1 "* ]]; then
      echo "Invalid host: $1 (allowed: ${(j:, :)allowed_hosts})"
      exit 1
    fi
    # Environment variables have priority over config.ini in Trilium
    export TRILIUM_NETWORK_HOST="$1"
    HOST="$1"
  fi
  local log_file="/tmp/triliumnext.nohup.out"
  # Same command as trilium.sh, with an absolute path to the bundled Node.js (used to find the process again).
  # setsid is used instead of nohup: Node.js resets the SIGHUP handler, so nohup does not keep it alive after the terminal is closed.
  cd /opt/tools/triliumnext || exit 1
  setsid -f /opt/tools/triliumnext/node/bin/node main.mjs &> "$log_file"
  echo "Starting TriliumNext..."

  # timeout variables
  TIMEOUT=100  # Timeout in seconds
  INTERVAL=5   # Time between check in seconds
  TIME_ELAPSED=0

  # Check if app start until timeout
  while [ $TIME_ELAPSED -lt $TIMEOUT ]; do
    if lsof -Pi :"$PORT" -sTCP:LISTEN -t >/dev/null ; then
      echo "TriliumNext is running on http://$HOST:$PORT"
      exit 0
    fi

    sleep $INTERVAL
    TIME_ELAPSED=$((TIME_ELAPSED + INTERVAL))
    # No need to wait for the timeout if the process already exited (e.g. port already in use)
    if ! pgrep -f "/opt/tools/triliumnext/node/bin/node" >/dev/null ; then
      echo "TriliumNext exited during startup..."
      break
    fi
    echo "Waiting for TriliumNext to start ... ($TIME_ELAPSED/$TIMEOUT seconds)"
  done

  echo "Application failed to start (after $TIME_ELAPSED seconds)..."
  kill_app
  sleep 2
  pkill -9 -f "/opt/tools/triliumnext/node/bin/node" 2>/dev/null
  echo "Starting logs:"
  cat "$log_file"
  exit 2
}

# Function to test the application
function test_app() {
  get_config_values
  local log_file="/tmp/triliumnext.nohup.out"
  cd /opt/tools/triliumnext || exit 1
  setsid -f /opt/tools/triliumnext/node/bin/node main.mjs &> "$log_file"

  # timeout variables
  TIMEOUT=60  # Timeout in seconds
  INTERVAL=2  # Time between check in seconds
  TIME_ELAPSED=0

  # Check if app start until timeout
  while [ $TIME_ELAPSED -lt $TIMEOUT ]; do
    if lsof -Pi :"$PORT" -sTCP:LISTEN -t >/dev/null ; then
      echo "TriliumNext started successfully, stopping now..."
      kill_app
      exit 0
    fi

    sleep $INTERVAL
    TIME_ELAPSED=$((TIME_ELAPSED + INTERVAL))
    if ! pgrep -f "/opt/tools/triliumnext/node/bin/node" >/dev/null ; then
      echo "TriliumNext exited during startup..."
      break
    fi
    echo "Waiting for TriliumNext to start ... ($TIME_ELAPSED/$TIMEOUT seconds)"
  done

  echo "Application failed to start (after $TIME_ELAPSED seconds)..."
  kill_app
  sleep 2
  pkill -9 -f "/opt/tools/triliumnext/node/bin/node" 2>/dev/null
  echo "Starting logs:"
  cat "$log_file"
  exit 1
}

# Function to stop the application
function stop_app() {
  get_config_values
  if lsof -Pi :"$PORT" -s TCP:LISTEN -t >/dev/null ; then
    echo "TriliumNext is running on http://$HOST:$PORT, stopping now..."
    kill_app
    sleep 2
    if lsof -Pi :"$PORT" -sTCP:LISTEN -t >/dev/null ; then
      echo "Something went wrong, TriliumNext still runs"
      exit 1
    else
      echo "TriliumNext stopped."
      exit 0
    fi
  else
    echo "Application is not running..."
  fi
}

# Function to configure the application
function configure_app() {
  get_config_values
  if lsof -Pi :"$PORT" -s TCP:LISTEN -t >/dev/null ; then
    echo "TriliumNext is running on http://$HOST:$PORT"
    curl --request POST "http://$HOST:$PORT/api/setup/new-document"
    curl --request POST --data-urlencode "password1=$TRILIUM_PASSWORD" --data-urlencode "password2=$TRILIUM_PASSWORD" "http://$HOST:$PORT/set-password"
    exit 0
  else
    echo "Application is not running..."
    exit 1
  fi
}

# Function to backup the database in a directory (default: /workspace), the application has to be running
function backup_app() {
  get_config_values
  local dest_dir="${1:-/workspace}"
  local api_host="$HOST"
  [[ "$api_host" == "0.0.0.0" ]] && api_host="localhost"
  local api="http://$api_host:$PORT/etapi"

  if ! lsof -Pi :"$PORT" -sTCP:LISTEN -t >/dev/null ; then
    echo "TriliumNext is not running, start it first (triliumnext-start)"
    exit 1
  fi

  local token
  token=$(jq -n --arg p "$TRILIUM_PASSWORD" '{password: $p, tokenName: "exegol-backup"}' \
    | curl --silent --fail --request POST "$api/auth/login" --header "Content-Type: application/json" --data @- \
    | jq -r '.authToken // empty')
  if [[ -z "$token" ]]; then
    echo "Login failed, if the password was changed: TRILIUM_PASSWORD='...' triliumnext-backup"
    exit 1
  fi

  # Trilium only keeps letters, digits, "-" and "_" in a backup name
  local host_name
  host_name=$(hostname)
  local name="${host_name//[^a-zA-Z0-9_-]/}-$(date +%Y-%m-%d_%H%M%S)"
  local http_code
  http_code=$(curl --silent --output /dev/null --write-out "%{http_code}" --request PUT --header "Authorization: $token" "$api/backup/$name")
  # the API token created for this backup is not needed anymore
  curl --silent --output /dev/null --request POST --header "Authorization: $token" "$api/auth/logout"
  if [[ "$http_code" != "204" ]]; then
    echo "Backup failed (HTTP $http_code), see $TRILIUM_DATA_DIR/log"
    exit 1
  fi

  # the extension depends on the backup settings (.db, or .tnbackup when encrypted)
  local files=( "$TRILIUM_DATA_DIR"/backup/backup-"$name".*(N) )
  if [[ ${#files} -eq 0 ]]; then
    echo "Backup file not found in $TRILIUM_DATA_DIR/backup"
    exit 1
  fi
  local ext="${files[1]##*.}"
  local dest="$dest_dir/trilium-backup-$name.$ext"
  mkdir -p "$dest_dir"
  cp "${files[1]}" "$dest"
  chmod 600 "$dest"
  echo "Backup saved: $dest ($(du -h "$dest" | cut -f1))"
  echo "Restore it on another instance with: triliumnext-restore $dest"
  exit 0
}

# Function to restore a backup (.db file) in place of the current database, the current one is kept aside
function restore_app() {
  local src="$1"
  if [[ -z "$src" || ! -f "$src" ]]; then
    echo "Usage: $0 restore <backup.db>"
    exit 1
  fi
  if ! head -c 15 "$src" | grep -q "SQLite format 3"; then
    echo "$src is not a Trilium database (.db). An encrypted .tnbackup has to be restored from the web interface:"
    echo "Options > Database > Start over > Restore from backup"
    exit 1
  fi

  zsh /opt/tools/triliumnext/triliumnext-manager.sh stop || exit 1

  local ts
  ts=$(date +%Y%m%d%H%M%S)
  mkdir -p "$TRILIUM_DATA_DIR/replaced"
  local f
  for f in document.db document.db-wal document.db-shm; do
    [[ -f "$TRILIUM_DATA_DIR/$f" ]] && mv "$TRILIUM_DATA_DIR/$f" "$TRILIUM_DATA_DIR/replaced/$f.$ts"
  done
  cp "$src" "$TRILIUM_DATA_DIR/document.db"
  chmod 600 "$TRILIUM_DATA_DIR/document.db"
  echo "Previous database kept in $TRILIUM_DATA_DIR/replaced (suffix $ts)"
  echo "The password is now the one of the restored backup"

  exec zsh /opt/tools/triliumnext/triliumnext-manager.sh start
}

# Check script arguments
if [[ "$1" == "test" ]]; then
  test_app
elif [[ "$1" == "start" ]]; then
  start_app "$2"
elif [[ "$1" == "stop" ]]; then
  stop_app
elif [[ "$1" == "configure" ]]; then
  configure_app
elif [[ "$1" == "backup" ]]; then
  backup_app "$2"
elif [[ "$1" == "restore" ]]; then
  restore_app "$2"
else
  echo "Usage: $0 [test|start [host]|stop|configure|backup [dest_dir]|restore <backup.db>]"
  exit 1
fi