# SPDX-License-Identifier: Apache-2.0
# Noble's Tomb 2.9 splits escaped spaces in bind-hooks. Port just the
# two field reads from later Tomb versions. The installed engine still
# owns mounting, ordering and handling missing targets. Only trusted
# distribution code is transformed here, before reading vault content.
() {
    local body=$functions[exec_safe_bind_hooks]
    [[ -n $body ]] || return 1
    [[ $body == *'__ESC_SPACE__'* ]] && return 0
    local first='s="${h[(w)1]}"' second='d="${h[(w)2]}"'
    [[ $body == *"$first"* && $body == *"$second"* ]] || return 0

    # Control characters are excluded by OctoVault's path validation.
    local mask='h=${h//\\ /$ov_space}'
    local restore='s=${s//$ov_space/ } d=${d//$ov_space/ }'
    body=${body/"$first"/"$mask"$'\n'"$first"}
    body=${body/"$second"/"$second"$'\n'"$restore"}
    functions[exec_safe_bind_hooks]="local ov_space=\$'\\x1f'"$'\n'"$body"
}
