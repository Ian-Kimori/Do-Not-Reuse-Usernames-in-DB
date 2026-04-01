# Do-Not-Reuse-Usernames-in-DB

Here is the complete test procedure with explicit pass/fail conditions:

---

**STEP 1 — Get the user list**
```sql
SELECT host, user, plugin,
IF(plugin = 'mysql_native_password',
'WEAK SHA1', 'STRONG SHA2') AS HASHTYPE
FROM mysql.user WHERE user NOT IN
('mysql.infoschema', 'mysql.session', 'mysql.sys') AND
plugin NOT LIKE 'auth%' AND plugin <> 'mysql_no_login' AND
LENGTH(authentication_string) > 0
ORDER BY plugin;
```

For every user returned work through Steps 2 to 6.

---

**STEP 2 — Classify each user into exactly one category**

| Category | Example username | Status |
|---|---|---|
| System account | `root`, `mariadb.sys` | ✅ PASS |
| Named person | `j.smith`, `dba_alice` | ✅ PASS |
| Single application | `app_payments`, `zabbix`, `galera_sst` | ✅ PASS |
| Generic/shared name | `admin`, `user`, `test`, `db`, `backup` | ❌ FAIL |
| Cannot be classified | No owner identifiable | ❌ FAIL |

| Condition | Status |
|---|---|
| Every user maps to exactly one person, app, or system | ✅ PASS |
| Any user is shared between two people or applications | ❌ FAIL |
| Any user has a generic non-descriptive name | ❌ FAIL |

---

**STEP 3 — Check for duplicate password hashes (same credentials reused)**
```sql
SELECT u1.user, u2.user, u1.host
FROM mysql.user u1
JOIN mysql.user u2
  ON u1.authentication_string = u2.authentication_string
  AND u1.user <> u2.user
WHERE u1.user NOT IN ('mysql.infoschema','mysql.session','mysql.sys')
AND LENGTH(u1.authentication_string) > 0;
```

| Condition | Status |
|---|---|
| No rows returned | ✅ PASS — no shared credentials |
| Any rows returned | ❌ FAIL — two users share same password |

---

**STEP 4 — Check privileges to detect cross-application reuse**
```sql
SELECT user, host, db,
       Select_priv, Insert_priv, Update_priv,
       Delete_priv, Grant_priv
FROM mysql.db
WHERE user NOT IN ('mysql.infoschema','mysql.session','mysql.sys')
ORDER BY user;
```

| Condition | Status |
|---|---|
| Each user has privileges on only one database | ✅ PASS |
| One user has privileges across multiple unrelated databases | ❌ FAIL — indicates reuse across applications |

---

**STEP 5 — Check for anonymous users**
```sql
SELECT host, user 
FROM mysql.user 
WHERE user = '' OR user IS NULL;
```

| Condition | Status |
|---|---|
| No rows returned | ✅ PASS |
| Any rows returned | ❌ FAIL — anonymous access exists |

---

**STEP 6 — Check for stale/inactive accounts**
```sql
SELECT user, host,
       password_last_changed,
       password_expired,
       account_locked
FROM mysql.user
WHERE user NOT IN ('mysql.infoschema','mysql.session','mysql.sys')
ORDER BY user;
```

| Condition | Status |
|---|---|
| All accounts have recent `password_last_changed` | ✅ PASS |
| Account `password_last_changed` is NULL | ❌ FAIL — never been used or set up properly |
| Account `password_expired = Y` but still active | ❌ FAIL — expired account not disabled |
| Account exists with no known current owner | ❌ FAIL — stale account |

---

**Overall pass/fail logic:**

```
Any user shared between 2+ people/apps?         YES → FAIL
Any generic/unidentifiable username?             YES → FAIL
Any two users share same password hash?          YES → FAIL
Any user has privileges across unrelated DBs?    YES → FAIL
Any anonymous users exist?                       YES → FAIL
Any stale accounts with no current owner?        YES → FAIL
All accounts pass every check above?             YES → PASS
```

---

**Remediation:**
```sql
-- Rename a generic account to something descriptive
RENAME USER 'admin'@'%' TO 'dba_john'@'192.168.1.10';

-- Lock a stale account
ALTER USER 'olduser'@'host' ACCOUNT LOCK;

-- Drop an account no longer needed
DROP USER 'olduser'@'host';

-- Force password change where hashes are duplicated
ALTER USER 'username'@'host' PASSWORD EXPIRE;
```
