param([int]$days=3)
#CFG#
$port=$DEV_PORT;$key=[long]$DEV_KEY
$LOG=Join-Path $PSScriptRoot 'agent.log'
$IPF=Join-Path $PSScriptRoot 'device-ip.txt'
$STAMP=Join-Path $PSScriptRoot 'last-pull.txt'
$USTAMP=Join-Path $PSScriptRoot 'last-users.txt'
$UPSTAMP=Join-Path $PSScriptRoot 'last-update.txt'
$HBF=Join-Path $PSScriptRoot 'heartbeat.txt'
$OKSTAMP=Join-Path $PSScriptRoot 'last-ok.txt'
$BKSTAMP=Join-Path $PSScriptRoot 'last-backup.txt'
$BKTRY=Join-Path $PSScriptRoot 'last-backup-try.txt'
$ARSTAMP=Join-Path $PSScriptRoot 'last-archive.txt'
$FUSTAMP=Join-Path $PSScriptRoot 'last-full2.txt'
$FUTRY=Join-Path $PSScriptRoot 'last-full-try.txt'
$SYSTAMP=Join-Path $PSScriptRoot 'last-sync.txt'
function Beat(){try{Set-Content -Path $HBF -Value (Get-Date).ToString('o')}catch{}}
$ip=$DEV_IP;try{if(Test-Path $IPF){$t=(Get-Content $IPF -Raw).Trim();if($t -match '^\d+\.\d+\.\d+\.\d+$'){$ip=$t}}}catch{}
function Log([string]$m){$l=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+'  '+$m;try{if((Test-Path $LOG) -and (Get-Item $LOG).Length -gt 500000){Remove-Item $LOG -Force};Add-Content -Path $LOG -Value $l -Encoding UTF8}catch{};Write-Host $l}
$ErrorActionPreference='Stop'
$script:sess=0;$script:rep=65534;$script:st=$null
$enc=[Text.Encoding]::ASCII
$TAB=[string][char]9
function Put16([byte[]]$b,[int]$o,[long]$v){$b[$o]=[byte]($v -band 255);$b[$o+1]=[byte](($v -shr 8) -band 255)}
function Put32([byte[]]$b,[int]$o,[long]$v){for($k=0;$k -lt 4;$k++){$b[$o+$k]=[byte](($v -shr (8*$k)) -band 255)}}
function Chk([byte[]]$p){[long]$c=0;$i=0;while($i+1 -lt $p.Length){$c+=[long]$p[$i]+([long]$p[$i+1]*256);if($c -gt 65535){$c-=65535};$i+=2};if($i -lt $p.Length){$c+=[long]$p[$p.Length-1]};while($c -gt 65535){$c-=65535};$c=-($c+1);while($c -lt 0){$c+=65535};return [long]$c}
function Send([int]$cmd,[byte[]]$data){
  if($null -eq $data){$data=New-Object byte[] 0}
  $buf=New-Object byte[] (8+$data.Length)
  Put16 $buf 0 $cmd;Put16 $buf 4 $script:sess;Put16 $buf 6 $script:rep
  [Array]::Copy($data,0,$buf,8,$data.Length)
  $c=Chk $buf
  $r=$script:rep+1;if($r -ge 65535){$r-=65535}
  Put16 $buf 2 $c;Put16 $buf 6 $r
  $top=New-Object byte[] (8+$buf.Length)
  Put16 $top 0 0x5050;Put16 $top 2 0x7D82;Put32 $top 4 $buf.Length
  [Array]::Copy($buf,0,$top,8,$buf.Length)
  $script:st.Write($top,0,$top.Length);$script:st.Flush()
}
function ReadN([int]$n){$b=New-Object byte[] $n;$got=0;while($got -lt $n){$k=$script:st.Read($b,$got,$n-$got);if($k -le 0){throw 'CLOSED'};$got+=$k};return ,$b}
function Recv(){
  $h=ReadN 8
  if(([BitConverter]::ToUInt16($h,0) -ne 0x5050) -or ([BitConverter]::ToUInt16($h,2) -ne 0x7D82)){throw 'BADHEADER'}
  $len=[int][BitConverter]::ToUInt32($h,4)
  $p=ReadN $len
  $script:rep=[BitConverter]::ToUInt16($p,6)
  $d=New-Object byte[] ($len-8);if($len -gt 8){[Array]::Copy($p,8,$d,0,$len-8)}
  return @{cmd=[int][BitConverter]::ToUInt16($p,0);sess=[int][BitConverter]::ToUInt16($p,4);data=$d}
}
function CommKey([long]$k0,[long]$sid){
  [long]$k=0;for($i=0;$i -lt 32;$i++){if(($k0 -band ([long]1 -shl $i)) -ne 0){$k=($k -shl 1) -bor 1}else{$k=$k -shl 1}}
  $k=($k+$sid) -band 0xFFFFFFFF
  $b=New-Object byte[] 4;Put32 $b 0 $k
  $b[0]=$b[0] -bxor 0x5A;$b[1]=$b[1] -bxor 0x4B;$b[2]=$b[2] -bxor 0x53;$b[3]=$b[3] -bxor 0x4F
  $tk=50
  $o=New-Object byte[] 4
  $o[0]=$b[2] -bxor $tk;$o[1]=$b[3] -bxor $tk;$o[2]=$tk;$o[3]=$b[1] -bxor $tk
  return ,$o
}
function ReadBuffer([int]$cmd,[int]$fct=0){
  $cs=New-Object byte[] 11;$cs[0]=1;Put16 $cs 1 $cmd;Put32 $cs 3 $fct
  Send 1503 $cs;$r=Recv
  if($r.cmd -eq 1501){return ,$r.data}
  if($r.cmd -ne 2000){throw ('READ '+$r.cmd)}
  $size=[long][BitConverter]::ToUInt32($r.data,1)
  $ms=New-Object IO.MemoryStream
  $start=0;$max=65472
  while($start -lt $size){
    $n=[long][Math]::Min([long]$max,[long]($size-$start))
    $c=New-Object byte[] 8;Put32 $c 0 $start;Put32 $c 4 $n
    Send 1504 $c;$r=Recv
    if($r.cmd -eq 1501){$ms.Write($r.data,0,$r.data.Length)}
    elseif($r.cmd -eq 1500){
      $need=[long][BitConverter]::ToUInt32($r.data,0);$got=0
      while($got -lt $need){$q=Recv;if($q.cmd -eq 1501){$ms.Write($q.data,0,$q.data.Length);$got+=$q.data.Length}elseif($q.cmd -eq 2000){break}else{throw ('CHUNK '+$q.cmd)}}
      if($got -ge $need){try{$null=Recv}catch{}}
    } else {throw ('CHUNK '+$r.cmd)}
    $start+=$n
  }
  Send 1502 $null;try{$null=Recv}catch{}
  return ,$ms.ToArray()
}
function Dt([long]$t){$s=$t%60;$t=[long][Math]::Floor($t/60);$mi=$t%60;$t=[long][Math]::Floor($t/60);$h=$t%24;$t=[long][Math]::Floor($t/24);$d=$t%31+1;$t=[long][Math]::Floor($t/31);$mo=$t%12+1;$t=[long][Math]::Floor($t/12);$y=$t+2000;return ('{0:0000}-{1:00}-{2:00} {3:00}:{4:00}:{5:00}' -f $y,$mo,$d,$h,$mi,$s)}
function PullDevice([string]$tip,[string]$from,[string]$to){
$script:sess=0;$script:rep=65534;$script:st=$null
$cl=$null
try{
  $cl=New-Object Net.Sockets.TcpClient
  $ar=$cl.BeginConnect($tip,$port,$null,$null)
  if(-not $ar.AsyncWaitHandle.WaitOne(7000)){throw 'NOREPLY'}
  $cl.EndConnect($ar)
  $cl.ReceiveTimeout=20000;$cl.SendTimeout=20000
  $script:st=$cl.GetStream()
  Send 1000 $null;$r=Recv;$script:sess=$r.sess
  if($r.cmd -eq 2005){Send 1102 (CommKey $script:key $script:sess);$r=Recv;if($r.cmd -ne 2000){throw 'AUTH'}}
  elseif($r.cmd -ne 2000){throw ('CONNECT '+$r.cmd)}
  $records=0
  Send 50 $null;$r=Recv
  $nusers=0
  if($r.cmd -eq 2000 -and $r.data.Length -ge 80){$records=[BitConverter]::ToInt32($r.data,32);$nusers=[BitConverter]::ToInt32($r.data,16)}
  $buf=ReadBuffer 13
  $out=New-Object Collections.Generic.List[string]
  if($buf.Length -ge 4){
    $total=[long][BitConverter]::ToUInt32($buf,0)
    if($records -gt 0 -and ($total % $records) -eq 0){$rs=[int]($total/$records)}elseif($total % 40 -eq 0){$rs=40}elseif($total % 16 -eq 0){$rs=16}else{$rs=8}
    for($o=4;$o+$rs -le $buf.Length;$o+=$rs){
      if($rs -eq 40){$uid=$enc.GetString($buf,$o+2,24).Split([char]0)[0];$ts=[BitConverter]::ToUInt32($buf,$o+27)}
      elseif($rs -eq 16){$uid=[string][BitConverter]::ToUInt32($buf,$o);$ts=[BitConverter]::ToUInt32($buf,$o+4)}
      else{$uid=[string][BitConverter]::ToUInt16($buf,$o);$ts=[BitConverter]::ToUInt32($buf,$o+3)}
      $dt=Dt $ts
      $dd=$dt.Substring(0,10);if($dd -ge $from -and $dd -le $to){$out.Add($uid+$TAB+$dt)}
    }
  }
  $script:users=$null;$script:uerr='want='+$script:wantUsers+' n='+$nusers
  if($script:wantUsers -and $nusers -gt 0){try{
    $ub=ReadBuffer 9 5;$ul=New-Object Collections.Generic.List[object]
    if($ub.Length -ge 4){$ut=[long][BitConverter]::ToUInt32($ub,0);$us=72;if(($ut % $nusers) -eq 0){$us=[int]($ut/$nusers)};if($us -ne 72 -and $us -ne 28){$us=72}
      $u8=New-Object Text.UTF8Encoding($false,$true);$ar=[Text.Encoding]::GetEncoding(1256)
      for($o=4;$o+$us -le $ub.Length;$o+=$us){
        if($us -eq 72){$nb=New-Object byte[] 24;[Array]::Copy($ub,$o+11,$nb,0,24);$fid=$enc.GetString($ub,$o+48,24).Split([char]0)[0]}
        else{$nb=New-Object byte[] 8;[Array]::Copy($ub,$o+8,$nb,0,8);$fid=[string][BitConverter]::ToUInt32($ub,$o+24)}
        $z=[Array]::IndexOf($nb,[byte]0);if($z -ge 0){$nb=$nb[0..([Math]::Max(0,$z-1))];if($z -eq 0){$nb=@()}}
        $nm='';if($nb.Count -gt 0){try{$nm=$u8.GetString([byte[]]$nb)}catch{$nm=$ar.GetString([byte[]]$nb)}}
        if($fid){$ul.Add(@{fp=[string]$fid;name=$nm.Trim()})}
      }}
    $script:users=$ul;$script:uerr+=' bytes='+$ub.Length+' got='+$ul.Count
  }catch{$script:users=$null;$script:uerr+=' ERR '+$_.Exception.Message+' @'+$_.InvocationInfo.ScriptLineNumber}}
  try{Send 1001 $null;$null=Recv}catch{}
  $script:rows=$out;$script:recs=$records;$script:err=''
}catch{
  $script:rows=$null;$script:err=[string]$_.Exception.Message
}finally{if($cl){$cl.Close()}}
}

try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12}catch{}
$HDRS=@{apikey=$SB_KEY}
function Rpc([string]$fn,$body){
  $j=$body|ConvertTo-Json -Depth 4 -Compress
  return Invoke-RestMethod -Method Post -Uri ($SB_URL.TrimEnd('/')+'/rest/v1/rpc/'+$fn) -Headers $HDRS -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($j)) -TimeoutSec 60
}
function JStr([string]$v){$o=New-Object Text.StringBuilder;[void]$o.Append('"');foreach($ch in $v.ToCharArray()){$n=[int]$ch;if($ch -eq '"'){[void]$o.Append('\"')}elseif($ch -eq '\'){[void]$o.Append('\\')}elseif($n -lt 32 -or $n -gt 126){[void]$o.Append('\u'+$n.ToString('x4'))}else{[void]$o.Append($ch)}};[void]$o.Append('"');return $o.ToString()}
function PushUsers($L){
  $o=New-Object Text.StringBuilder;[void]$o.Append('{"p_key":'+(JStr $AGENT_KEY)+',"p_rows":[');$f=$true
  foreach($u in $L){if(-not $f){[void]$o.Append(',')};$f=$false;[void]$o.Append('{"fp":'+(JStr ([string]$u['fp']))+',"name":'+(JStr ([string]$u['name']))+'}')}
  [void]$o.Append(']}')
  Invoke-RestMethod -Method Post -Uri ($SB_URL.TrimEnd('/')+'/rest/v1/rpc/push_users') -Headers $HDRS -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($o.ToString())) -TimeoutSec 60|Out-Null
}
function RpcRaw([string]$fn,[int]$sec,$more){
  $q=@{p_key=$AGENT_KEY};if($more){foreach($k in $more.Keys){$q[$k]=$more[$k]}};$j=$q|ConvertTo-Json -Compress
  $r=Invoke-WebRequest -UseBasicParsing -Method Post -Uri ($SB_URL.TrimEnd('/')+'/rest/v1/rpc/'+$fn) -Headers $HDRS -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($j)) -TimeoutSec $sec
  return ,$r.RawContentStream.ToArray()
}
function AllParts([string]$kind){
  $names=@([Text.Encoding]::UTF8.GetString((RpcRaw 'agent_parts' 60 @{p_kind=$kind}))|ConvertFrom-Json|ForEach-Object{$_});if($names.Count -lt 20){throw 'no parts'}
  $ms=New-Object IO.MemoryStream;$h=[Text.Encoding]::UTF8.GetBytes('{"kind":"basma-hr-'+$kind+'","v":4,"at":"'+(Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')+'"');$ms.Write($h,0,$h.Length)
  foreach($n in $names){
    $b=$null;for($t=1;$t -le 3;$t++){try{$b=RpcRaw 'agent_part' 60 @{p_kind=$kind;p_t=[string]$n};break}catch{if($t -eq 3){throw ('part '+$n+': '+$_.Exception.Message)};Start-Sleep -Seconds (5*$t);Beat}}
    if($b.Length -lt 2 -or ($b[0] -ne 91 -and $b[0] -ne 123)){throw ('bad part '+$n)}
    $h=[Text.Encoding]::UTF8.GetBytes(',"'+$n+'":');$ms.Write($h,0,$h.Length);$ms.Write($b,0,$b.Length);Beat;Start-Sleep -Milliseconds 400
  }
  $ms.WriteByte(125);$script:partN=$names.Count;return ,$ms.ToArray()
}
function BackupNow(){
  try{
    $dir=Join-Path $PSScriptRoot 'backups';if(-not(Test-Path $dir)){New-Item -ItemType Directory -Path $dir|Out-Null}
    $bytes=AllParts 'drive';if($bytes.Length -lt 100){throw 'empty'}
    $f=Join-Path $dir ('basma-backup-'+(Get-Date).ToString('yyyy-MM-dd')+'.json.gz')
    $fs=[IO.File]::Create($f);$gz=New-Object IO.Compression.GZipStream($fs,[IO.Compression.CompressionMode]::Compress);$gz.Write($bytes,0,$bytes.Length);$gz.Close();$fs.Close()
    Set-Content -Path $BKSTAMP -Value (Get-Date).ToString('o')
    Get-ChildItem $dir -Filter 'basma-backup-*.json.gz'|Sort-Object Name -Descending|Select-Object -Skip 60|Remove-Item -Force
    Log ('backup saved '+$f+' ('+[Math]::Round($bytes.Length/1024)+' KB)')
  }catch{Log ('ERR backup: '+$_.Exception.Message)}
}
function Hours([string]$f){try{if(Test-Path $f){return ((Get-Date)-[datetime](Get-Content $f -Raw).Trim()).TotalHours}}catch{};return 99999}
function DriveDir(){
  foreach($dl in 'D','E','F','G','H','I','J','K'){foreach($nm in @('My Drive',(-join([char[]](0x0645,0x0644,0x0641,0x0627,0x062A,0x064A))),'Mon Drive')){$md=$dl+':\'+$nm;if(Test-Path -LiteralPath (Join-Path $md 'BasmaHR-backups')){return $md}}}
  return $null
}
function MkD([string]$p){if(-not(Test-Path -LiteralPath $p)){New-Item -ItemType Directory -Path $p -Force|Out-Null};return $p}
function Md5([string]$p){return (Get-FileHash -LiteralPath $p -Algorithm MD5).Hash.ToLower()}
function PayCache(){
  $dir=MkD (Join-Path $PSScriptRoot 'pay');$out=@();$u8=New-Object Text.UTF8Encoding($false)
  $l=[Text.Encoding]::UTF8.GetString((RpcRaw 'agent_payl' 60))|ConvertFrom-Json
  foreach($x in @($l.files)){
    if(-not $x -or -not $x.n){continue}
    $sg=([string]$x.n) -split '[\\/]';if($sg.Count -lt 2 -or $sg -contains '..' -or $sg -contains ''){continue}
    $p=$dir;foreach($s in $sg){$p=Join-Path $p $s}
    if(-not(Test-Path -LiteralPath $p) -or (Md5 $p) -ne [string]$x.h){
      $r=[Text.Encoding]::UTF8.GetString((RpcRaw 'agent_payf' 60 @{p_n=[string]$x.n}))|ConvertFrom-Json
      if(-not $r.t){throw ('empty '+$x.n)}
      $null=MkD ([IO.Path]::GetDirectoryName($p));[IO.File]::WriteAllText($p,[string]$r.t,$u8);Beat
      if((Md5 $p) -ne [string]$x.h){Remove-Item -LiteralPath $p -Force;throw ('check failed '+$x.n)}
    }
    $out+=@{n=[string]$x.n;p=$p;sg=$sg;h=[string]$x.h}
  }
  return $out
}
function PayDrive([string]$root){
  try{
    $n=0
    foreach($x in @(PayCache)){
      if(-not $x){continue}
      $to=$root;foreach($s in $x.sg){$to=Join-Path $to $s}
      if(Test-Path -LiteralPath $to){
        if((Md5 $to) -eq $x.h){continue}
        if((Get-Item -LiteralPath $x.p).Length -lt (Get-Item -LiteralPath $to).Length*0.9){$kp=Join-Path (MkD (Join-Path (Join-Path $root $x.sg[0]) 'old')) ((Get-Date).ToString('yyyy-MM-dd')+' '+$x.sg[-1]);if(-not(Test-Path -LiteralPath $kp)){Copy-Item -LiteralPath $to -Destination $kp}}
      }
      $null=MkD ([IO.Path]::GetDirectoryName($to));Copy-Item -LiteralPath $x.p -Destination $to -Force;if((Md5 $to) -ne $x.h){throw 'copy check failed'};$n++;Beat
    }
    if($n -gt 0){Log ('salary archive on drive: '+$n+' files')}
  }catch{Log ('ERR salary archive: '+$_.Exception.Message)}
}
function ArchiveNow(){
  $t0=Get-Date;$nd=0;$nt=0;$np=0;$bad=0
  try{
    Set-Content -Path $ARSTAMP -Value (Get-Date).ToString('o')
    $md=DriveDir;if(-not $md){Log 'archive: google drive not found on this pc';return}
    $j=@{p_key=$AGENT_KEY}|ConvertTo-Json -Compress
    $r=Invoke-WebRequest -UseBasicParsing -Method Post -Uri ($SB_URL.TrimEnd('/')+'/rest/v1/rpc/agent_arch') -Headers $HDRS -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($j)) -TimeoutSec 120
    $a=[Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())|ConvertFrom-Json
    $root=MkD (Join-Path $md ([string]$a.root))
    $dd=MkD (Join-Path $root ([string]$a.data))
    foreach($f in @(Get-ChildItem (Join-Path $PSScriptRoot 'backups') -Filter 'basma-backup-*.json.gz'|Sort-Object Name -Descending|Select-Object -First 30)){$to=Join-Path $dd $f.Name;if((-not(Test-Path -LiteralPath $to)) -or (Get-Item -LiteralPath $to).Length -ne $f.Length){Copy-Item -LiteralPath $f.FullName -Destination $to -Force;$nd++}}
    $u8=New-Object Text.UTF8Encoding($true)
    foreach($x in @($a.days)){if(-not $x){continue};$to=Join-Path (MkD (Join-Path (Join-Path $root ([string]$a.diary)) ([string]$x.d))) ([string]$x.f);$tx=([string]$x.t) -replace "`r?`n","`r`n";$old='';if(Test-Path -LiteralPath $to){$old=[IO.File]::ReadAllText($to)};if($old -ne $tx){[IO.File]::WriteAllText($to,$tx,$u8);$nt++}}
    PayDrive $root
    Beat
    $have=@{};$PH=Join-Path $root ([string]$a.pics)
    $h2=@{apikey=$SB_KEY;Authorization=('Bearer '+$SB_KEY);'x-agent-key'=$AGENT_KEY}
    $tmp=Join-Path $PSScriptRoot 'photo.tmp'
    foreach($x in @($a.photos)){
      if(-not $x){continue}
      if(((Get-Date)-$t0).TotalSeconds -gt 150){break}
      $m=[string]$x.d;$pd=Join-Path $PH $m
      if(-not $have.ContainsKey($m)){$s=@{};if(Test-Path -LiteralPath $pd){foreach($q in @(Get-ChildItem -LiteralPath $pd -Filter '*.jpg')){$k=$q.BaseName;if($k.Length -ge 6){$s[$k.Substring($k.Length-6)]=1}}};$have[$m]=$s}
      $f=[string]$x.f;$id=$f.Substring($f.Length-10,6);if($have[$m].ContainsKey($id)){continue}
      try{
        Invoke-WebRequest -UseBasicParsing -Uri ($SB_URL.TrimEnd('/')+'/storage/v1/object/authenticated/moves/'+[string]$x.n) -Headers $h2 -OutFile $tmp -TimeoutSec 60
        $b=[IO.File]::ReadAllBytes($tmp);if($b.Length -lt 500 -or $b[0] -ne 255 -or $b[1] -ne 216){throw 'not a photo'}
        Copy-Item -LiteralPath $tmp -Destination (Join-Path (MkD $pd) $f) -Force;$have[$m][$id]=1;$np++
      }catch{$bad++;if($bad -eq 1){Log ('ERR photo: '+$_.Exception.Message)};if($bad -ge 5){break}}
      Beat
    }
    try{if(Test-Path $tmp){Remove-Item $tmp -Force}}catch{}
    if($nd+$nt+$np+$bad -gt 0){Log ('archive ok: backups '+$nd+', diary '+$nt+', photos '+$np+', failed '+$bad)}
  }catch{Log ('ERR archive: '+$_.Exception.Message)}
}
function BkCfg(){return [Text.Encoding]::UTF8.GetString((RpcRaw 'agent_bkcfg' 60))|ConvertFrom-Json}
function ZipAdd($z,[string]$n,[byte[]]$b){$e=$z.CreateEntry($n,[IO.Compression.CompressionLevel]::Optimal);$s=$e.Open();try{$s.Write($b,0,$b.Length)}finally{$s.Close()}}
function FullNow(){
  $tmp=Join-Path $PSScriptRoot 'full.tmp'
  try{
    Add-Type -AssemblyName System.IO.Compression
    $c=BkCfg;$dir=MkD (Join-Path $PSScriptRoot 'full')
    $data=AllParts 'full';if($data.Length -lt 1000 -or $data[$data.Length-1] -ne 125){throw 'short data'}
    Beat;$miss=0;if(Test-Path $tmp){Remove-Item $tmp -Force}
    $fs=[IO.File]::Create($tmp);$z=New-Object IO.Compression.ZipArchive($fs,[IO.Compression.ZipArchiveMode]::Create,$false,[Text.Encoding]::UTF8)
    try{
      ZipAdd $z ([string]$c.data) $data
      try{foreach($f in @(PayCache)){if($f){ZipAdd $z $f.n ([IO.File]::ReadAllBytes($f.p))}}}catch{$miss++;Log ('ERR pay files: '+$_.Exception.Message)}
      foreach($f in @($c.files)){try{$w=Invoke-WebRequest -UseBasicParsing -Uri (([string]$f.u)+'?t='+[DateTime]::Now.Ticks) -TimeoutSec 40;$b=$w.RawContentStream.ToArray();if($b.Length -lt 10){throw 'empty'};ZipAdd $z ([string]$f.n) $b}catch{$miss++};Beat}
    }finally{$z.Dispose();$fs.Close()}
    $to=Join-Path $dir (([string]$c.zip)+(Get-Date).ToString('yyyy-MM-dd')+'.zip')
    Move-Item -LiteralPath $tmp -Destination $to -Force
    Set-Content -Path $FUSTAMP -Value (Get-Date).ToString('o')
    Get-ChildItem -LiteralPath $dir -Filter '*.zip'|Sort-Object Name -Descending|Select-Object -Skip 10|Remove-Item -Force
    Log ('full copy ready ('+[Math]::Round((Get-Item -LiteralPath $to).Length/1024)+' KB, data '+[Math]::Round($data.Length/1024)+' KB, parts '+$script:partN+', missing files '+$miss+')')
  }catch{Log ('ERR full: '+$_.Exception.Message);try{if(Test-Path $tmp){Remove-Item $tmp -Force}}catch{}}
}
function CopyTree([string]$from,[string]$to,$t0){
  $n=0;if(-not(Test-Path -LiteralPath $from)){return 0}
  foreach($d in @(Get-ChildItem -LiteralPath $from|Where-Object{$_.PSIsContainer})){
    $dd=MkD (Join-Path $to $d.Name)
    $have=@{};foreach($h in @(Get-ChildItem -LiteralPath $dd)){$have[$h.Name]=$h}
    foreach($f in @(Get-ChildItem -LiteralPath $d.FullName|Where-Object{-not $_.PSIsContainer -and $_.Name -ne 'desktop.ini'})){
      if($have.ContainsKey($f.Name) -and $have[$f.Name].Length -eq $f.Length -and ($f.LastWriteTimeUtc-$have[$f.Name].LastWriteTimeUtc).TotalSeconds -lt 5){continue}
      if(((Get-Date)-$t0).TotalSeconds -gt 170){return $n}
      try{Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dd $f.Name) -Force;$n++}catch{}
      Beat
    }
  }
  return $n
}
function TrimOld([string]$dir,[string]$re,[int]$keep){
  if($keep -lt 30){return 0}
  $old=@(Get-ChildItem -LiteralPath $dir|Where-Object{-not $_.PSIsContainer -and $_.Name -match $re}|Sort-Object Name -Descending|Select-Object -Skip $keep)
  foreach($o in $old){Remove-Item -LiteralPath $o.FullName -Force};return $old.Count
}
function ZipDrive($c,[string]$md,$zips){
  $v=@{ok=$false;err=''}
  try{
    if(-not $md){throw 'nodrive'}
    $di=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($md));$v.free=[Math]::Round($di.AvailableFreeSpace/1GB,1);if($di.AvailableFreeSpace -lt 300MB){throw 'full'}
    $dd=MkD (Join-Path (MkD (Join-Path $md ([string]$c.root))) ([string]$c.cloud));$n=0;$last=$null
    foreach($z in $zips){
      $last=$z;$to=Join-Path $dd $z.Name;$h=(Get-FileHash -LiteralPath $z.FullName).Hash
      if((Test-Path -LiteralPath $to) -and (Get-Item -LiteralPath $to).Length -eq $z.Length -and (Get-FileHash -LiteralPath $to).Hash -eq $h){continue}
      Copy-Item -LiteralPath $z.FullName -Destination $to -Force;if((Get-FileHash -LiteralPath $to).Hash -ne $h){Remove-Item -LiteralPath $to -Force;throw 'copy check failed'};$n++;Beat
    }
    $re='^'+[regex]::Escape([string]$c.zip)+'\d{4}-\d{2}-\d{2}\.zip$';$x=(TrimOld $dd $re ([int]$c.keep))+(TrimOld $dd '^basma-backup-\d{4}-\d{2}-\d{2}\.json\.gz$' ([int]$c.keep))
    $v.last=$last.Name;$v.kb=[Math]::Round($last.Length/1024);$v.n=@(Get-ChildItem -LiteralPath $dd|Where-Object{$_.Name -match $re}).Count;$v.ok=$true
    if($n+$x -gt 0){Log ('copy on google drive: '+$v.n+' files, new '+$n+', old removed '+$x)}
  }catch{$v.err=[string]$_.Exception.Message;if($v.err.Length -gt 120){$v.err=$v.err.Substring(0,120)};Log ('ERR copy on google drive: '+$v.err)}
  return $v
}
function SyncNow(){
  $t0=Get-Date
  try{
    Set-Content -Path $SYSTAMP -Value (Get-Date).ToString('o')
    $c=BkCfg;$src=Join-Path $PSScriptRoot 'full';$zips=@();if(Test-Path $src){$zips=@(Get-ChildItem -LiteralPath $src -Filter '*.zip'|Sort-Object Name)}
    if($zips.Count -eq 0){return}
    $new=$zips[$zips.Count-1];$md=DriveDir;$rep=@{}
    foreach($d in @($c.dirs)){
      $d=[string]$d;$rt=[IO.Path]::GetPathRoot($d);$k=$rt.Substring(0,1);if($k -notmatch '[A-Za-z]'){$k=[string][char](65+$rep.Count)};$v=@{ok=$false;err=''}
      try{
        if(-not(Test-Path -LiteralPath $rt)){throw 'nodrive'}
        $di=New-Object IO.DriveInfo $rt;$v.free=[Math]::Round($di.AvailableFreeSpace/1GB,1)
        try{$v.disk=[int](Get-Partition -DriveLetter $k -ErrorAction Stop).DiskNumber}catch{}
        if($di.AvailableFreeSpace -lt 300MB){throw 'full'}
        $null=MkD $d;$np=0
        foreach($z in $zips){$to=Join-Path $d $z.Name;if((Test-Path -LiteralPath $to) -and (Get-Item -LiteralPath $to).Length -eq $z.Length -and [Math]::Abs(((Get-Item -LiteralPath $to).LastWriteTimeUtc-$z.LastWriteTimeUtc).TotalSeconds) -lt 5){continue}
          Copy-Item -LiteralPath $z.FullName -Destination $to -Force
          if((Get-FileHash -LiteralPath $to).Hash -ne (Get-FileHash -LiteralPath $z.FullName).Hash){Remove-Item -LiteralPath $to -Force;throw 'copy check failed'};Beat}
        [IO.File]::WriteAllText((Join-Path $d ([string]$c.readme)),(([string]$c.text) -replace "`r?`n","`r`n"),(New-Object Text.UTF8Encoding($true)))
        if($md){$r0=Join-Path $md ([string]$c.root);foreach($s in @([string]$c.diary,[string]$c.pics)){$np+=CopyTree (Join-Path $r0 $s) (Join-Path $d $s) $t0}}
        $v.last=$new.Name;$v.kb=[Math]::Round($new.Length/1024);$v.n=@(Get-ChildItem -LiteralPath $d -Filter '*.zip').Count
        $pp=Join-Path $d ([string]$c.pics);$v.ph=0;if(Test-Path -LiteralPath $pp){$v.ph=@(Get-ChildItem -LiteralPath $pp -Recurse -Filter '*.jpg').Count}
        $v.ok=$true;Log ('copy on '+$k+': '+$v.n+' files, photos '+$v.ph+', new '+$np)
      }catch{$v.err=[string]$_.Exception.Message;if($v.err.Length -gt 120){$v.err=$v.err.Substring(0,120)};Log ('ERR copy on '+$k+': '+$v.err)}
      $rep[$k]=$v
    }
    if($c.cloud){$rep['G']=ZipDrive $c $md $zips}
    Rpc 'agent_bkrep' @{p_key=$AGENT_KEY;p=$rep}|Out-Null
  }catch{Log ('ERR sync: '+$_.Exception.Message)}
}
function MyIPs(){try{return @([Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName())|Where-Object{$_.AddressFamily -eq 'InterNetwork' -and -not $_.ToString().StartsWith('169.254')}|ForEach-Object{$_.ToString()})}catch{return @()}}
function FindDevice(){
  $found=@()
  foreach($me in (MyIPs)){
    $pre=$me.Substring(0,$me.LastIndexOf('.')+1);$tries=@()
    for($n=1;$n -le 254;$n++){$a=$pre+$n;if($a -eq $me){continue};$c=New-Object Net.Sockets.TcpClient;$tries+=,@($a,$c,$c.BeginConnect($a,$port,$null,$null))}
    Start-Sleep -Milliseconds 1500
    foreach($t in $tries){try{if($t[2].IsCompleted -and $t[1].Connected){$found+=$t[0]}}catch{};try{$t[1].Close()}catch{}}
  }
  return $found
}
function DoPull([string]$from,[string]$to,[string]$why){
  Beat
  $script:wantUsers=$true;try{if(Test-Path $USTAMP){$script:wantUsers=($why -eq 'button') -or (((Get-Date)-[datetime](Get-Content $USTAMP -Raw).Trim()).TotalHours -ge 6)}}catch{}
  PullDevice $script:ip $from $to
  $tries=1;while($null -eq $script:rows -and $script:err -eq 'NOREPLY' -and $tries -lt 4){Start-Sleep -Seconds 8;Beat;PullDevice $script:ip $from $to;$tries++}
  if($null -eq $script:rows -and $script:err -eq 'NOREPLY'){
    $f=@(FindDevice)
    if($f.Count -gt 0 -and $f[0] -ne $script:ip){Log ('device not at '+$script:ip+', found at '+$f[0]);$script:ip=$f[0];try{Set-Content -Path $IPF -Value $f[0]}catch{};PullDevice $script:ip $from $to}
  }
  try{Set-Content -Path $STAMP -Value (Get-Date).ToString('o')}catch{}
  try{
    if($null -eq $script:rows){
      $m='ZKERR '+$script:err+' ip='+$script:ip+' pc='+((MyIPs) -join ',')
      Log ('ERR device ('+$why+'): '+$m)
      Rpc 'agent_report' @{p_key=$AGENT_KEY;p_msg=$m;p_new=0}|Out-Null
    }else{
      $list=@();foreach($l in $script:rows){$p=$l.Split([char]9);$list+=@{fp=$p[0];ts=$p[1]}}
      $added=0
      for($i=0;$i -lt $list.Count;$i+=500){
        $chunk=@($list[$i..([Math]::Min($i+499,$list.Count-1))])
        $added+=[int](Rpc 'push_punches' @{p_key=$AGENT_KEY;p_rows=$chunk;p_msg='ok'})
      }
      if($script:users -and $script:users.Count -gt 0){try{PushUsers $script:users;try{Set-Content -Path $USTAMP -Value (Get-Date).ToString('o')}catch{}}catch{Log ('ERR users: '+$_.Exception.Message)}}
      Rpc 'agent_report' @{p_key=$AGENT_KEY;p_msg='ok';p_new=$added}|Out-Null
      try{Set-Content -Path $OKSTAMP -Value (Get-Date).ToString('o')}catch{}
      Log ('OK ('+$why+') ip='+$script:ip+' device has '+$script:recs+' records; sent '+$list.Count+' from '+$from+' to '+$to+'; new '+$added+'; users: '+$script:uerr)
    }
  }catch{Log ('ERR upload: '+$_.Exception.Message)}
}
$script:ip=$ip;$script:key=$key
function SelfUpdate(){
  try{
    if(Test-Path $UPSTAMP){if(((Get-Date)-[datetime](Get-Content $UPSTAMP -Raw).Trim()).TotalMinutes -lt 30){return}}
    Set-Content -Path $UPSTAMP -Value (Get-Date).ToString('o')
    $me=$PSCommandPath;if(-not $me){return}
    $own=[IO.File]::ReadAllText($me)
    $a=$own.IndexOf('#CFG-BEGIN');$b=$own.IndexOf('#CFG-END');if($a -lt 0 -or $b -lt $a){return}
    $head=$own.Substring($a,$b-$a+8)
    $tpl=(Invoke-WebRequest -UseBasicParsing -Uri ('https://bamsastars-hr.github.io/agent-core.ps1?t='+[DateTime]::Now.Ticks) -TimeoutSec 30).Content
    if($tpl -is [byte[]]){$tpl=[Text.Encoding]::UTF8.GetString($tpl)}
    $tpl=[string]$tpl;if($tpl.Length -gt 0 -and [int]$tpl[0] -eq 65279){$tpl=$tpl.Substring(1)}
    if($tpl.IndexOf('#CFG#') -lt 0 -or $tpl.IndexOf('function PullDevice') -lt 0){return}
    $ci=$tpl.IndexOf('#CFG#');$new=($tpl.Substring(0,$ci)+$head+$tpl.Substring($ci+5)) -replace "`r?`n","`r`n"
    $pe=$null;$null=[System.Management.Automation.Language.Parser]::ParseInput($new,[ref]$null,[ref]$pe);if($pe -and $pe.Count -gt 0){Log 'update skipped: parse error';return}
    if(($own -replace "`r?`n","`n").TrimStart([char]65279) -ne ($new -replace "`r`n","`n")){[IO.File]::WriteAllText($me,$new,(New-Object Text.UTF8Encoding($true)));Log 'agent updated'}
  }catch{}
}
function ApplyCfg($q){try{if($q -and $q.zk){if($q.zk.key -ne $null -and "$($q.zk.key)" -match '^\d+$'){$script:key=[long]$q.zk.key};if("$($q.zk.ip)" -match '^\d+\.\d+\.\d+\.\d+$' -and -not (Test-Path $IPF)){$script:ip=[string]$q.zk.ip}}}catch{}}
$mtx=New-Object Threading.Mutex($false,'BasmaHRFingerprintAgent')
$own=$false;try{$own=$mtx.WaitOne(0)}catch{$own=$true}
if(-not $own){try{if(Test-Path $HBF){$hb=[datetime](Get-Content $HBF -Raw).Trim();if(((Get-Date)-$hb).TotalMinutes -ge 5){
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'"|Where-Object{$_.ProcessId -ne $PID -and $_.CommandLine -like '*basma-agent.ps1*'}|ForEach-Object{try{Stop-Process -Id $_.ProcessId -Force}catch{}}
  Log 'stuck agent stopped';Start-Sleep -Seconds 1;try{$own=$mtx.WaitOne(0)}catch{$own=$true}}}}catch{}}
if(-not $own){exit}
Beat
try{$tk=Get-ScheduledTask -TaskName 'BasmaHR Fingerprint' -ErrorAction Stop;if($tk.Settings.DisallowStartIfOnBatteries -or $tk.Settings.StopIfGoingOnBatteries){$st=$tk.Settings;$st.DisallowStartIfOnBatteries=$false;$st.StopIfGoingOnBatteries=$false;$st.ExecutionTimeLimit='PT10M';Set-ScheduledTask -TaskName 'BasmaHR Fingerprint' -Settings $st|Out-Null;Log 'task fixed: runs on battery'}}catch{}
try{
  SelfUpdate
  $q0=$null;try{$q0=Rpc 'agent_poll' @{p_key=$AGENT_KEY};ApplyCfg $q0}catch{}
  $bkH=Hours $BKSTAMP
  if($q0 -and ($bkH -ge 26 -or ($bkH -ge 12 -and (Get-Date).Hour -ge 21)) -and (Hours $BKTRY) -ge 0.5){Set-Content -Path $BKTRY -Value (Get-Date).ToString('o');Beat;BackupNow;if((Hours $BKSTAMP) -lt 1){try{Remove-Item $ARSTAMP -Force -ErrorAction SilentlyContinue}catch{}}}
  if($q0 -and (Hours $ARSTAMP) -ge 3){Beat;ArchiveNow}
  $slot=(Get-Date).Date.AddHours(21);if((Get-Date) -lt $slot){$slot=$slot.AddDays(-1)}
  $fuL=[datetime]'2000-01-01';try{if(Test-Path $FUSTAMP){$fuL=[datetime](Get-Content $FUSTAMP -Raw).Trim()}}catch{}
  if($q0 -and $fuL -lt $slot -and (Hours $FUTRY) -ge 0.5){Set-Content -Path $FUTRY -Value (Get-Date).ToString('o');Beat;FullNow;if((Hours $FUSTAMP) -lt 1){try{Remove-Item $SYSTAMP -Force -ErrorAction SilentlyContinue}catch{}}}
  if($q0 -and (Hours $SYSTAMP) -ge 3){Beat;SyncNow}
  $due=$false;$now=Get-Date
  $times=@('10:00','12:00','15:00','20:30');try{if($q0 -and $q0.zk -and $q0.zk.times){$times=@($q0.zk.times)}}catch{}
  $lastOk=[datetime]'2000-01-01';try{if(Test-Path $OKSTAMP){$lastOk=[datetime](Get-Content $OKSTAMP -Raw).Trim()}}catch{}
  $lastTry=[datetime]'2000-01-01';try{if(Test-Path $STAMP){$lastTry=[datetime](Get-Content $STAMP -Raw).Trim()}}catch{}
  foreach($t in $times){try{$slot=[datetime]::ParseExact($now.ToString('yyyy-MM-dd')+' '+([string]$t).Trim(),'yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture);if($now -ge $slot -and $lastOk -lt $slot -and ($now-$slot).TotalHours -lt 3){$due=$true}}catch{}}
  if($due -and ($now-$lastTry).TotalMinutes -lt 15){$due=$false}
  $today=(Get-Date).ToString('yyyy-MM-dd')
  if($q0 -and $q0.go){$due=$false;$f=[string]$q0.from;$t=[string]$q0.to;if($f -notmatch '^\d{4}-\d{2}-\d{2}$'){$f=(Get-Date).AddDays(-3).ToString('yyyy-MM-dd')};if($t -notmatch '^\d{4}-\d{2}-\d{2}$'){$t=$today};DoPull $f $t 'button'}
  if($days -gt 3 -or $due){DoPull ((Get-Date).AddDays(-$days).ToString('yyyy-MM-dd')) $today 'auto'}
  if($days -le 3){
    $end=(Get-Date).AddSeconds(54)
    while((Get-Date) -lt $end){
      Start-Sleep -Seconds 4
      Beat
      $q=$null;try{$q=Rpc 'agent_poll' @{p_key=$AGENT_KEY}}catch{}
      ApplyCfg $q
      if($q -and $q.go){
        $f=[string]$q.from;$t=[string]$q.to
        if($f -notmatch '^\d{4}-\d{2}-\d{2}$'){$f=(Get-Date).AddDays(-3).ToString('yyyy-MM-dd')}
        if($t -notmatch '^\d{4}-\d{2}-\d{2}$'){$t=(Get-Date).ToString('yyyy-MM-dd')}
        DoPull $f $t 'button'
      }
    }
  }
}finally{try{$mtx.ReleaseMutex()}catch{}}
