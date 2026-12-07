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
  (capture("^(?<utc>[0-9-]+T[0-9:]+)(?:\\.(?<frac>[0-9]+))?(?<tz>Z|(?<sign>[+-])(?<hh>[0-9]{2}):(?<mm>[0-9]{2}))$") // error("invalid snapshot time")) |
  (if .tz=="Z" then 0 else ((.hh|tonumber)*3600+(.mm|tonumber)*60) *
    (if .sign=="-" then -1 else 1 end) end) as $zone |
  [((.utc+"Z"|fromdateiso8601)-$zone), (((.frac // "")+"000000000")[0:9])];
def snapshot_lines($history):
  fromstream(1|truncate_stream(inputs)) | snapshot_info |
  (if $history then . else {id,time,hostname} end) |
  (.time|sort_time) as $date | "\($date[0])\t\($date[1])\t\(.id)\t\(tojson)";
def sorted_page: reduce inputs as $row (initial_page;append_row($row)) | page_result;

# Restic orders snapshots with identical timestamps differently on subsequent
# searches. First count hits by ID without storing the match array. The sorted
# snapshot stream then determines which pinned snapshots contribute to a page.
def hit_counts:
  reduce (inputs | select(length==2 and (.[0]|length)==2 and
    (.[0][1]=="snapshot" or .[0][1]=="hits"))) as $e
    ({counts:{},group:null};
     $e[0][0] as $group | if .group!=$group then .group=$group|.id=null|.hits=null else . end |
     if $e[0][1]=="snapshot" then .id=$e[1] else .hits=$e[1] end |
     if .id!=null and .hits!=null then
       if (.id|full_id) and (.hits|type=="number" and .>=0 and floor==.) then .counts[.id]=.hits
       else error("invalid search group") end
     else . end) | .counts;
def search_plan($counts):
  reduce inputs as $s ({remaining:$offset,wanted:($limit+1),groups:[]};
    (if $counts==null then $offset+$limit+1 else $counts[$s.id] // 0 end) as $hits |
    if .wanted==0 or $hits==0 then .
    elif .remaining>=$hits then .remaining-=$hits
    else ([$hits-.remaining,.wanted]|min) as $n |
      .groups += [$s+{skip:.remaining,take:$n,hits:($counts[$s.id] // null)}] |
      .wanted-=$n | .remaining=0 end) | .groups;

# Restic can write the snapshot ID after its matches. Until the ID is known,
# retain only a page at the beginning of this group and a page at the one
# nonzero within-snapshot offset. The parser never materializes a match array.
def match_events:
  foreach (inputs|select((.[0]|length)==2 and .[0][1]=="snapshot" and length==2 or
    (.[0]|length)==4 and .[0][1]=="matches" and
      (length==1 or .[0][3]=="path" or .[0][3]=="type"))) as $e
    ({row:{}}; $e[0] as $p | .event=null |
     if $p[1]=="snapshot" then .event={group:$p[0],id:$e[1]}
     elif ($e|length)==2 then .row[$p[3]]=$e[1]
     elif (.row.path|type=="string") and (.row.type|type=="string") then
       .event={group:$p[0],row:.row} | .row={}
     else error("invalid search match") end; .event // empty);
def save_group($rules):
  if .group==null then .
  else $rules[.id] as $rule |
    if $rule==null or ($rule.hits!=null and .n!=$rule.hits) then error("snapshot changed during search")
    else .pages[.id]=((if $rule.skip>0 then .slice else .prefix end)[:$rule.take]) end
  end;
def pinned_matches($plan):
  INDEX($plan[]; .id) as $rules | ($plan|map(.skip)|max) as $skip |
  (reduce match_events as $e ({pages:{},group:null};
    if .group!=$e.group then save_group($rules) |
      .group=$e.group|.id=null|.n=0|.prefix=[]|.slice=[] else . end |
    if $e.id then .id=$e.id
    else
      if .n<$limit+1 or ($skip>0 and .n>=$skip and .n<$skip+$limit+1) then
        if ($e.row.path|utf8bytelength)>190000 then error("path exceeds the response limit") else . end |
        if .n<$limit+1 then .prefix+=[$e.row] else . end |
        if $skip>0 and .n>=$skip then .slice+=[$e.row] else . end
      else . end | .n+=1
    end) | save_group($rules) | .pages) as $pages |
  reduce ($plan[] as $s | ($pages[$s.id] // [])[] | .+{snapshot:$s.id,time:$s.time,hostname:$s.hostname})
    as $row (initial_page | .seen=$offset; append_row($row)) | page_result;
