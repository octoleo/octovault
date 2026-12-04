# SPDX-License-Identifier: Apache-2.0
# Read the first two words with Tomb's own zsh word subscript semantics.
# Escaped spaces are protected before splitting, as in Tomb 2.13 and later.
octovault_bind_words() {
    local line=${1//\\ /__ESC_SPACE__}
    local first=${line[(w)1]} second=${line[(w)2]}
    reply=( "${first//__ESC_SPACE__/ }" "${second//__ESC_SPACE__/ }" )
}

# Planning and inventory need the effective mappings even for absent paths.
# The native mount callback skips absent entries, so inspect the bounded owner
# snapshot without running that callback. Tomb's map is keyed by source;
# keep first appearance order for display and the last target for that source.
if [[ $ZSH_EVAL_CONTEXT == toplevel && ${1-} == --inspect ]]; then
    typeset -a reply sources
    typeset -A targets
    snapshot=$(cat) || exit 1
    for line in ${(f)snapshot}; do
        octovault_bind_words "$line"
        [[ -n $reply[1] && -n $reply[2] ]] || exit 1
        (( ${+targets[$reply[1]]} )) || sources+=( "$reply[1]" )
        targets[$reply[1]]=$reply[2]
    done
    for s in "${sources[@]}"; do printf '%s\0%s\0' "$s" "${targets[$s]}"; done
    exit 0
fi

# Noble's Tomb 2.9 splits escaped spaces. Port only those field reads;
# the installed engine owns mounting, ordering and handling missing targets.
() {
    local body=$functions[exec_safe_bind_hooks]
    [[ -n $body ]] || return 1
    [[ $body == *'__ESC_SPACE__'* ]] && return 0
    local first='s="${h[(w)1]}"' second='d="${h[(w)2]}"'
    [[ $body == *"$first"* && $body == *"$second"* ]] || return 0
    body=${body/"$first"/'octovault_bind_words "$h"'$'\n''s=$reply[1]'}
    body=${body/"$second"/'d=$reply[2]'}
    functions[exec_safe_bind_hooks]='local -a reply'$'\n'"$body"
}
