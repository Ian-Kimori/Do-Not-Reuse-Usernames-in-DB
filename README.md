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
For each user you need to answer these three questions:

---

**Question 1 — Does the username identify exactly one owner?**

```
Is this user linked to one person, one application, or one system function?
YES → continue to Question 2
NO  → FAIL immediately
```

---

**Question 2 — Does the host restriction make sense for what this account does?**

| Host value | Account type | Status |
|---|---|---|
| `localhost` or specific IP | Any account type | ✅ PASS |
| `%` (any host) | Application account needing multi-region access | ⚠️ Justify |
| `%` (any host) | Human/admin account | ❌ FAIL — admin should never be `%` |
| `%` (any host) | No clear justification | ❌ FAIL |

---

**Question 3 — Does the same username appear with BOTH `%` AND `localhost`?**

This is your specific situation — two users have both `%` and `localhost` entries. Here is how to assess that:

```sql
-- See all host entries per username
SELECT user, host FROM mysql.user
WHERE user NOT IN ('mysql.infoschema','mysql.session','mysql.sys')
ORDER BY user, host;
```

| Scenario | Status |
|---|---|
| `appuser@localhost` AND `appuser@%` exist | ❌ FAIL — same username reused across two host contexts |
| `appuser@192.168.1.5` only | ✅ PASS — one user, one host |
| `appuser@localhost` only | ✅ PASS — one user, one host |
| `root@localhost` AND `root@%` | ❌ CRITICAL FAIL |

---

**Why both `%` and `localhost` is a fail for this control:**

Having the same username with two different host entries means:
- The account is reused across two different connection contexts
- If compromised, the attacker can connect from anywhere (`%`) AND locally
- It violates the one user = one purpose principle

---

**What a clean user list should look like:**

| User | Host | Classification | Status |
|---|---|---|---|
| `root` | `localhost` | System account | ✅ |
| `galera_sst` | `localhost` | Galera SST replication | ✅ |
| `zabbix` | `192.168.1.10` | Monitoring application | ✅ |
| `app_payments` | `10.0.1.5` | Payments application | ✅ |
| `backup_user` | `localhost` | Backup process | ✅ |
| `root` | `%` | System account | ❌ |
| `app_user` | `localhost` | ??? | ❌ same name two hosts |
| `app_user` | `%` | ??? | ❌ same name two hosts |

---

**For your two users with both `%` and `localhost` — run this:**

```sql
-- Get full details on the duplicate host users
SELECT u.user, u.host, u.plugin,
       d.db, d.Select_priv, d.Insert_priv,
       d.Update_priv, d.Delete_priv
FROM mysql.user u
LEFT JOIN mysql.db d ON u.user = d.user AND u.host = d.host
WHERE u.user IN (
  SELECT user FROM mysql.user
  WHERE user NOT IN ('mysql.infoschema','mysql.session','mysql.sys')
  GROUP BY user HAVING COUNT(*) > 1
)
ORDER BY u.user, u.host;
```

This shows you exactly what each duplicate entry can access, so you can determine:
- Are they doing the same job? → ❌ FAIL — consolidate into one account with correct host
- Are they doing different jobs under the same name? → ❌ FAIL — rename one to reflect its distinct purpose
- Is there a legitimate technical reason for both? → Document it, but still flag as ❌ FAIL for the audit
