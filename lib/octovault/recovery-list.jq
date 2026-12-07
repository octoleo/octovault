# SPDX-License-Identifier: Apache-2.0
# Keep the result comfortably below the service's serialized job limit. Apply
# the byte bound as well as the row bound, including on pages with long names.
def initial_page: {offset:$offset, next_offset:null, items:[], seen:0, bytes:0};
def append_row($row):
  if .next_offset != null then .
  elif .seen < $offset then .seen += 1
  else ($row | tojson | utf8bytelength) as $size |
    if (.items|length) >= $limit or (.bytes + $size > 190000) then
      if (.items|length)==0 then error("single recovery row exceeds the response limit")
      else .next_offset = ($offset + (.items|length)) end
    else .items += [$row] | .bytes += ($size+1) end
  end;
def page_result: {items,offset,next_offset};
def full_id: type=="string" and test("^[a-f0-9]{64}$");
def snapshot_info:
  if (.id|full_id) and (.time|type=="string") and (.paths|type=="array") then
    . as $s |
    (reduce .paths[] as $root ({paths:[],length:0,paths_truncated:false};
      if .paths_truncated then .
      else ($root|tojson|utf8bytelength) as $n |
        if (.length+$n+1)>16000 then .paths_truncated=true
        else .paths+=[$root] | .length+=($n+1) end
      end)) | del(.length) |
    . + {id:$s.id,time:$s.time,hostname:($s.hostname | if type=="string" and utf8bytelength<=1024 then . else null end)}
  else error("invalid snapshot metadata") end;
def ls_page($dir):
  reduce inputs as $node (initial_page + {header:null,found:($dir=="/")};
    ($node.struct_type // $node.message_type) as $kind |
    if $kind=="snapshot" then .header=($node|snapshot_info)
    elif $kind=="node" and $node.type=="dir" and $node.path==$dir then .found=true
    elif $kind=="node" and ($node.path|type=="string") then
      (if $dir=="/" then "/" else $dir+"/" end) as $prefix |
      if ($node.path|startswith($prefix)) and
        ($node.path|ltrimstr($prefix)|length>0 and (contains("/")|not)) then
        append_row($node|{name,path,type,size,mtime})
      else . end
    else . end) |
  if .header == null then error("missing snapshot header")
  elif .found==false then error("snapshot folder not found")
  else page_result + (.header | {snapshot:.id,time,hostname,paths,paths_truncated}) + {path:$dir} end;

# Numeric epoch seconds and separately padded fractional seconds make the sort
# chronological across the different time zones stored by the backup clients.
def sort_time:
  capture("^(?<utc>[0-9-]+T[0-9:]+)(?:\\.(?<frac>[0-9]+))?(?<tz>Z|(?<sign>[+-])(?<hh>[0-9]{2}):(?<mm>[0-9]{2}))$") |
  (if .tz=="Z" then 0 else ((.hh|tonumber)*3600+(.mm|tonumber)*60) *
    (if .sign=="-" then -1 else 1 end) end) as $zone |
  [((.utc+"Z"|fromdateiso8601)-$zone), (((.frac // "")+"000000000")[0:9])];
def snapshot_lines:
  fromstream(1|truncate_stream(inputs)) | snapshot_info |
  (.time|sort_time) as $date | "\($date[0])\t\($date[1])\t\(.id)\t\(tojson)";
def sorted_page: reduce inputs as $row (initial_page;append_row($row)) | page_result;

# Restic emits one JSON array containing all snapshot groups. Within each
# group, the snapshot ID can follow a large array of matches. Accumulate only
# path/type for the current match and the rows retained for this page.
def search_page:
  reduce (inputs | select(.[0]|length>=2)) as $e
    (initial_page + {row:{},ids:{},keep:{},group:null};
     $e[0] as $p |
     if .group != $p[0] then .group=$p[0] | .current_id=null | .row={} else . end |
     if $p[1]=="snapshot" and ($e|length)==2 then
       if ($e[1]|full_id) then .current_id=$e[1] |
         if .keep[($p[0]|tostring)] then .ids[($p[0]|tostring)]=$e[1] else . end
       else error("invalid search snapshot") end
     elif $p[1]=="matches" and ($p|length)==4 then
       if ($e|length)==2 then
         if $p[3]=="path" or $p[3]=="type" then .row[$p[3]]=$e[1] else . end
       elif (.row.path|type=="string") and (.row.type|type=="string") then
         (.items|length) as $before |
         append_row(.row + {group:$p[0]}) |
         if (.items|length)>$before then
           .keep[($p[0]|tostring)]=true |
           if .current_id then .ids[($p[0]|tostring)]=.current_id else . end
         else . end | .row={}
       else error("invalid search match") end
     else . end) |
  .ids as $ids | page_result | .items |= map(. + {snapshot:$ids[(.group|tostring)]} | del(.group) |
    if (.snapshot|full_id) then . else error("missing search snapshot") end);
def date_results($snapshots):
  (reduce $snapshots[] as $s ({}; .[$s.id]=$s)) as $index |
  . as $page | reduce .items[] as $row (initial_page | .seen=$offset;
    $index[$row.snapshot] as $s |
    if $s==null then error("search snapshot disappeared")
    else append_row($row + {time:$s.time,hostname:$s.hostname}) end) |
  page_result | .next_offset=(.next_offset // $page.next_offset);
