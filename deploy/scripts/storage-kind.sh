#!/bin/sh
# Best effort, read only. Use the mount that will contain the beacon database.
# A non-rotating device might itself be virtual. Never infer a safe write rate.
storage_kind() {
    path=$1
    [ -n "$path" ] || return 1
    while [ ! -e "$path" ]; do
        parent=$(dirname -- "$path") || return 1
        [ "$parent" != "$path" ] || return 1
        path=$parent
    done
    case $(uname -s) in
        Linux)
            source=$(findmnt -n -o SOURCE -T "$path") || return 1
            # findmnt may append a btrfs subvolume or a bind mount root.
            source=${source%%\[*}
            case "$source" in /dev/*) ;; *) return 1 ;; esac
            devices=$(lsblk -snro TYPE,ROTA -- "$source") || return 1
            # Follow partitions and stacked devices to their backing disks.
            printf '%s\n' "$devices" | awk '
                $1 == "disk" && $2 == "0" { flash=1 }
                $1 == "disk" && $2 == "1" { spinning=1 }
                END {
                    if (flash) print "non-rotating (possible SSD)"
                    else if (spinning) print "rotational"
                    else exit 1
                }'
            ;;
        Darwin)
            device=$(df -P "$path" | awk 'NR == 2 {print $1}')
            [ -n "$device" ] || return 1
            case $(LC_ALL=C diskutil info "$device" | awk '/Solid State:/ {print $NF}') in
                Yes) echo "non-rotating (possible SSD)" ;;
                No) echo rotational ;;
                *) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}
storage_kind "${1:-}" 2>/dev/null || echo "unknown (may be SSD)"
