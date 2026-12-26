"""
RoleRadius: a read-only access auditor for Snowflake, as one Streamlit in Snowflake app.

It reads SNOWFLAKE.ACCOUNT_USAGE and never runs DDL or DML. Every GRANT, REVOKE
and DROP it comes up with is printed for you to read and run yourself.

Setup: the app owner role needs IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE.
ACCESS_HISTORY is optional and needs Enterprise Edition.

Things it gets wrong or can't see:
  * ACCOUNT_USAGE runs up to 2-3 hours behind.
  * Future grants, and privileges granted straight to a user, are ignored.
  * QUERY_HISTORY only records the primary role, so a role people use through
    secondary roles looks idle.
  * System roles are guessed: any account role with no owner. Check the list
    under "Role settings" the first time you run this.
  * Database roles are keyed as DB.ROLE. Worth checking one in Role explorer
    after you deploy.
"""

import html
import re
from collections import defaultdict, deque

import numpy as np
import pandas as pd
import streamlit as st
from snowflake.snowpark.context import get_active_session

st.set_page_config(page_title="RoleRadius", layout="wide")
session = get_active_session()

# The only role name hard-coded here. Snowflake gives PUBLIC to every user and you can't
# rename it. Everything else is worked out from the account (see "Role settings").
PUBLIC_ROLE = "PUBLIC"
ROLE_KINDS = ("ROLE", "DATABASE_ROLE")
HISTORY_DAYS = 90          # how far back we load revoked grants and queries
MAX_SQL_LINES = 500        # per generated script
MAX_PATHS = 100            # per user and object
MAX_WATCHLIST = 200
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2}

# --- Styling ---
st.markdown(
    """
<style>
.block-container {padding-top: 2.2rem; max-width: 1400px;}
h1, h2, h3 {letter-spacing: -0.01em;}
.aa-sub {opacity: .7; margin: -0.6rem 0 1.2rem 0;}
.aa-tiles {display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: .4rem 0 1.2rem 0;}
.aa-tile {border: 1px solid rgba(128,128,128,.28); border-radius: 12px; padding: 12px 16px;}
.aa-tile .n {font-size: 1.9rem; font-weight: 650; line-height: 1.15; font-variant-numeric: tabular-nums;}
.aa-tile .l {font-size: .82rem; opacity: .72;}
.aa-tile.high {border-left: 4px solid #d92d20;} .aa-tile.medium {border-left: 4px solid #dc8a04;} .aa-tile.low {border-left: 4px solid #2e7cc4;}
.aa-sev {display: inline-block; padding: 1px 10px; border-radius: 999px; font-size: .74rem; font-weight: 650; letter-spacing: .04em; text-transform: uppercase;}
.aa-sev.high {background: #fde8e6; color: #b42318;} .aa-sev.medium {background: #fdf0d2; color: #93590b;} .aa-sev.low {background: #e4eef9; color: #1d5a96;}
.aa-path {display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 6px 0; font-size: .86rem;}
.aa-chip {font-family: ui-monospace, SFMono-Regular, Menlo, monospace; border: 1px solid rgba(128,128,128,.35); border-radius: 6px; padding: 2px 8px;}
.aa-chip.user {background: rgba(46,124,196,.14);} .aa-chip.obj {background: rgba(15,118,110,.16);}
.aa-arrow {opacity: .55;}
.aa-note {font-size: .84rem; opacity: .72;}
</style>
""",
    unsafe_allow_html=True,
)


def tiles(items):
    """items: list of (label, value) or (label, value, css_class)."""
    body = "".join(
        f'<div class="aa-tile {it[2] if len(it) > 2 else ""}"><div class="n">{it[1]}</div><div class="l">{html.escape(it[0])}</div></div>'
        for it in items
    )
    st.markdown(f'<div class="aa-tiles">{body}</div>', unsafe_allow_html=True)


def _wide():
    """Streamlit renamed the full-width argument in 1.49, so pick whichever this version takes."""
    try:
        major, minor = (int(x) for x in st.__version__.split(".")[:2])
    except Exception:
        major, minor = 1, 0
    return {"width": "stretch"} if (major, minor) >= (1, 49) else {"use_container_width": True}


def show_df(df, height=None):
    kwargs = {**_wide(), "hide_index": True}
    if height:
        kwargs["height"] = height
    st.dataframe(df, **kwargs)


def download(df, name):
    """CSV export. Older SiS runtimes have no download button, so skip it there."""
    if df is None or df.empty:
        return
    try:
        st.download_button(f"Download {name}.csv", df.to_csv(index=False), file_name=f"{name}.csv", mime="text/csv", key=f"dl_{name}")
    except Exception:
        pass


def sql_block(lines, title="Generated SQL (review before running)"):
    if not lines:
        return
    extra = len(lines) - MAX_SQL_LINES
    body = lines[:MAX_SQL_LINES] + ([f"-- ... {extra} more statement(s) not shown"] if extra > 0 else [])
    st.markdown(f"**{title}**")
    st.code("\n".join(body), language="sql")


# --- Data loading (cached) ---
@st.cache_data(ttl=600, show_spinner="Reading role grants from ACCOUNT_USAGE...")
def load_role_grants():
    return session.sql(f"""
        SELECT GRANTEE_NAME, GRANTED_TO, PRIVILEGE, GRANTED_ON, NAME, TABLE_CATALOG, TABLE_SCHEMA,
               GRANT_OPTION, GRANTED_BY, CREATED_ON, DELETED_ON
        FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES
        WHERE GRANTED_TO IN ('ROLE', 'ACCOUNT ROLE', 'DATABASE_ROLE')
          AND (DELETED_ON IS NULL OR DELETED_ON >= DATEADD(day, -{HISTORY_DAYS}, CURRENT_TIMESTAMP()))
    """).to_pandas()


@st.cache_data(ttl=600, show_spinner="Reading user grants...")
def load_user_grants():
    return session.sql(f"""
        SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS
        WHERE DELETED_ON IS NULL OR DELETED_ON >= DATEADD(day, -{HISTORY_DAYS}, CURRENT_TIMESTAMP())
    """).to_pandas()


@st.cache_data(ttl=600, show_spinner="Reading users...")
def load_users():
    return session.sql("SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.USERS WHERE DELETED_ON IS NULL").to_pandas()


@st.cache_data(ttl=600, show_spinner="Reading roles...")
def load_roles():
    return session.sql("SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.ROLES WHERE DELETED_ON IS NULL").to_pandas()


@st.cache_data(ttl=3600, show_spinner=f"Summarising {HISTORY_DAYS} days of query activity...")
def load_usage():
    return session.sql(f"""
        SELECT USER_NAME, ROLE_NAME, MAX(START_TIME) AS LAST_USED, COUNT(*) AS QUERIES
        FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
        WHERE START_TIME >= DATEADD(day, -{HISTORY_DAYS}, CURRENT_TIMESTAMP())
          AND ROLE_NAME IS NOT NULL
        GROUP BY 1, 2
    """).to_pandas()


def load_object_access(fq_name):
    """Who queried this object recently. Slow on big accounts, so it only runs on a click.

    A query on a view logs the view under DIRECT_OBJECTS_ACCESSED and its tables under
    BASE_OBJECTS_ACCESSED. We need both, or every view looks unused.
    """
    return session.sql(
        f"""
        SELECT ah.USER_NAME, MAX(ah.QUERY_START_TIME) AS LAST_ACCESS, COUNT(DISTINCT ah.QUERY_ID) AS QUERIES
        FROM SNOWFLAKE.ACCOUNT_USAGE.ACCESS_HISTORY ah,
             LATERAL FLATTEN(input => ARRAY_CAT(
                 COALESCE(ah.DIRECT_OBJECTS_ACCESSED, ARRAY_CONSTRUCT()),
                 COALESCE(ah.BASE_OBJECTS_ACCESSED, ARRAY_CONSTRUCT()))) f
        WHERE ah.QUERY_START_TIME >= DATEADD(day, -{HISTORY_DAYS}, CURRENT_TIMESTAMP())
          AND f.value:"objectName"::STRING = ?
        GROUP BY 1 ORDER BY 2 DESC
        """,
        params=[fq_name],
    ).to_pandas()


# --- SQL text helpers ---
_BARE = re.compile(r"[A-Z_][A-Z0-9_$]*")
# Legal-looking names that still fail unquoted. Yes, people do name a role ORDER.
_RESERVED = set("""
    ACCOUNT ALL ALTER AND ANY AS BETWEEN BY CASE CAST CHECK COLUMN CONNECT CONNECTION CONSTRAINT
    CREATE CROSS CURRENT CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER DATABASE DELETE
    DISTINCT DROP ELSE EXISTS FALSE FOLLOWING FOR FROM FULL GRANT GROUP GSCLUSTER HAVING ILIKE IN
    INCREMENT INNER INSERT INTERSECT INTO IS ISSUE JOIN LATERAL LEFT LIKE LOCALTIME LOCALTIMESTAMP
    MINUS NATURAL NOT NULL OF ON OR ORDER ORGANIZATION QUALIFY REGEXP REVOKE RIGHT RLIKE ROW ROWS
    SAMPLE SCHEMA SELECT SET SOME START TABLE TABLESAMPLE THEN TO TRIGGER TRUE TRY_CAST UNION UNIQUE
    UPDATE USING VALUES VIEW WHEN WHENEVER WHERE WITH
""".split())


def ident(name):
    """Quote a name only when Snowflake needs it."""
    name = str(name)
    return name if _BARE.fullmatch(name) and name not in _RESERVED else '"' + name.replace('"', '""') + '"'


def clean(v):
    return None if v is None or (isinstance(v, float) and np.isnan(v)) or v is pd.NaT else v


def utc(series):
    return pd.to_datetime(series, utc=True, errors="coerce")


# --- Access model ---
class Model:
    def __init__(self, g, ug, users, roles, usage):
        self.now = pd.Timestamp.now(tz="UTC")
        self.rtype = {}                       # role key -> ROLE | DATABASE_ROLE
        self.inherits = defaultdict(set)      # role -> roles granted to it
        self.inherited_by = defaultdict(set)  # role -> roles it is granted to
        self.role_users = defaultdict(set)
        self.user_roles = defaultdict(set)
        self.grants = defaultdict(list)       # role -> [(priv, on, fq)]
        self.holders = defaultdict(set)       # (priv, on, fq) -> roles holding it directly
        self.by_object = defaultdict(list)    # (on, fq) -> [(role, priv)]
        self.parts = {}                       # (on, fq) -> (db, schema, name)
        self.with_option = set()              # (role, (priv, on, fq)) granted WITH GRANT OPTION
        self.owned_roles = defaultdict(set)   # role -> roles it owns
        # Who issued each grant. Dropping a role also revokes the grants it issued.
        self.priv_issuers = defaultdict(set)  # (role, (priv, on, fq)) -> issuing roles
        self.edge_issuers = defaultdict(set)  # (role, inherited role) -> issuing roles
        self.user_issuers = defaultdict(set)  # (user, role) -> issuing roles
        self._up, self._down = {}, {}
        self._prep_role_grants(g)
        self._prep_user_grants(ug)
        self._prep_users(users)
        self._prep_roles(roles)
        self._prep_usage(usage)
        self.all_users = set(self.user_info) | set(self.user_roles)
        self.roles = sorted(set(self.rtype) | set(self.role_users))
        for r in self.roles:
            self.rtype.setdefault(r, "ROLE")

    # preparation
    def _prep_role_grants(self, g):
        g = g.copy()
        g.columns = [c.upper() for c in g.columns]
        for c in ("CREATED_ON", "DELETED_ON"):
            g[c] = utc(g[c])
        g["GRANTED_ON"] = g["GRANTED_ON"].astype(str).str.replace(" ", "_")
        is_dbrole = g["GRANTED_TO"].eq("DATABASE_ROLE")
        # A database role only holds privileges inside its own database.
        own_db = np.where(g["GRANTED_ON"].eq("DATABASE"), g["NAME"], g["TABLE_CATALOG"])
        qualify = is_dbrole & ~g["GRANTEE_NAME"].astype(str).str.contains(".", regex=False) & pd.notna(own_db)
        g["GRANTEE"] = np.where(qualify, pd.Series(own_db, index=g.index).astype(str) + "." + g["GRANTEE_NAME"].astype(str), g["GRANTEE_NAME"])
        g["GRANTEE_TYPE"] = np.where(is_dbrole, "DATABASE_ROLE", "ROLE")
        target_dbrole = g["GRANTED_ON"].eq("DATABASE_ROLE")
        tq = target_dbrole & ~g["NAME"].astype(str).str.contains(".", regex=False) & g["TABLE_CATALOG"].notna()
        g["TARGET"] = np.where(tq, g["TABLE_CATALOG"].astype(str) + "." + g["NAME"].astype(str), g["NAME"])
        on, db, sch, name = g["GRANTED_ON"], g["TABLE_CATALOG"], g["TABLE_SCHEMA"], g["NAME"].astype(str)
        g["FQ"] = np.select(
            [on.eq("ACCOUNT"),
             db.notna() & sch.notna() & ~on.isin(["DATABASE", "SCHEMA"]),
             on.eq("SCHEMA") & db.notna()],
            ["ACCOUNT", db.astype(str) + "." + sch.astype(str) + "." + name, db.astype(str) + "." + name],
            default=name,
        )
        self.all_grants = g
        active = g[g["DELETED_ON"].isna()]

        role_edges = active[active["GRANTED_ON"].isin(ROLE_KINDS) & active["PRIVILEGE"].eq("USAGE")]
        for grantee, gtype, target, ttype, by in zip(role_edges["GRANTEE"], role_edges["GRANTEE_TYPE"], role_edges["TARGET"], role_edges["GRANTED_ON"], role_edges["GRANTED_BY"]):
            self.edge_issuers[(grantee, target)].add(clean(by))
            self.inherits[grantee].add(target)
            self.inherited_by[target].add(grantee)
            self.rtype[grantee] = gtype
            self.rtype[target] = ttype

        owned = active[active["GRANTED_ON"].isin(ROLE_KINDS) & active["PRIVILEGE"].eq("OWNERSHIP")]
        for owner, target in zip(owned["GRANTEE"], owned["TARGET"]):
            self.owned_roles[owner].add(target)

        # Two roles can issue the same grant, so note the issuers before dropping duplicates.
        obj = active[~active["GRANTED_ON"].isin(ROLE_KINDS)]
        for role, priv, kind, fq, by, opt in zip(obj["GRANTEE"], obj["PRIVILEGE"], obj["GRANTED_ON"], obj["FQ"], obj["GRANTED_BY"], obj["GRANT_OPTION"]):
            key = (role, (priv, kind, fq))
            self.priv_issuers[key].add(clean(by))
            if str(opt).lower() == "true":
                self.with_option.add(key)
        obj = obj.drop_duplicates(subset=["GRANTEE", "PRIVILEGE", "GRANTED_ON", "FQ"])
        self.obj = obj[["GRANTEE", "GRANTEE_TYPE", "PRIVILEGE", "GRANTED_ON", "TABLE_CATALOG", "TABLE_SCHEMA", "NAME", "FQ", "GRANT_OPTION", "CREATED_ON"]].reset_index(drop=True)
        for role, gtype, priv, kind, d, s, n, fq in zip(obj["GRANTEE"], obj["GRANTEE_TYPE"], obj["PRIVILEGE"], obj["GRANTED_ON"], obj["TABLE_CATALOG"], obj["TABLE_SCHEMA"], obj["NAME"], obj["FQ"]):
            self.rtype.setdefault(role, gtype)
            self.grants[role].append((priv, kind, fq))
            self.holders[(priv, kind, fq)].add(role)
            self.by_object[(kind, fq)].append((role, priv))
            self.parts[(kind, fq)] = (clean(d), clean(s), n)

    def _prep_user_grants(self, ug):
        ug = ug.copy()
        ug.columns = [c.upper() for c in ug.columns]
        for c in ("CREATED_ON", "DELETED_ON"):
            ug[c] = utc(ug[c])
        self.all_user_grants = ug
        active = ug[ug["DELETED_ON"].isna() & ug["ROLE"].notna()]
        if "EXPIRES_ON" in active.columns:
            exp = utc(active["EXPIRES_ON"])
            active = active[exp.isna() | (exp > self.now)]
        issuers = active["GRANTED_BY"] if "GRANTED_BY" in active.columns else [None] * len(active)
        for role, user, by in zip(active["ROLE"], active["GRANTEE_NAME"], issuers):
            self.user_issuers[(user, role)].add(clean(by))
            self.role_users[role].add(user)
            self.user_roles[user].add(role)

    def _prep_users(self, users):
        self.user_info = {}
        if users is None or users.empty:
            return
        users = users.copy()
        users.columns = [c.upper() for c in users.columns]
        has = set(users.columns)
        for row in users.to_dict("records"):
            self.user_info[row["NAME"]] = {
                "disabled": str(row.get("DISABLED")).lower() == "true",
                "default_role": clean(row.get("DEFAULT_ROLE")),
                "has_mfa": (None if "HAS_MFA" not in has or clean(row.get("HAS_MFA")) is None else bool(row.get("HAS_MFA"))),
                "type": clean(row.get("TYPE")) or "PERSON",
                "last_login": clean(row.get("LAST_SUCCESS_LOGIN")),
            }

    def _prep_roles(self, roles):
        self.system_detected = set()   # account roles Snowflake created itself
        self.roles_view_ok = False
        if roles is None or roles.empty:
            return
        roles = roles.copy()
        roles.columns = [c.upper() for c in roles.columns]
        if "ROLE_TYPE" in roles.columns:
            roles = roles[roles["ROLE_TYPE"].fillna("ROLE").eq("ROLE")]
        for name in roles["NAME"].dropna():
            self.rtype.setdefault(name, "ROLE")
        if "OWNER" in roles.columns:
            # Custom roles always have an owner. System roles don't.
            self.roles_view_ok = True
            no_owner = roles["OWNER"].isna() | roles["OWNER"].astype(str).str.strip().eq("")
            self.system_detected = set(roles.loc[no_owner, "NAME"].dropna())

    def _prep_usage(self, usage):
        self.usage = None
        if usage is None:
            return
        usage = usage.copy()
        usage.columns = [c.upper() for c in usage.columns]
        usage["LAST_USED"] = utc(usage["LAST_USED"])
        self.usage = usage

    # traversals
    @staticmethod
    def _closure(edges, start, memo):
        if start in memo:
            return memo[start]
        seen, q = set(), deque([start])
        while q:
            for nxt in edges.get(q.popleft(), ()):
                if nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        memo[start] = frozenset(seen)
        return memo[start]

    def up(self, role):
        """Roles that `role` inherits from, at any depth."""
        return self._closure(self.inherits, role, self._up)

    def down(self, role):
        """Roles that inherit `role`, at any depth."""
        return self._closure(self.inherited_by, role, self._down)

    def direct_users(self, role):
        """Users granted the role directly. For PUBLIC that means everyone."""
        return self.all_users if role == PUBLIC_ROLE else self.role_users.get(role, set())

    def users_reaching(self, role):
        users = set(self.direct_users(role))
        for r in self.down(role):
            users |= self.direct_users(r)
        return users

    def effective_roles(self, user, drop_role=None, skip_edges=(), skip_user_grants=()):
        """Roles a user can use. The optional arguments pretend something was removed."""
        start = [r for r in self.user_roles.get(user, set()) | {PUBLIC_ROLE} if r != drop_role and (user, r) not in skip_user_grants]
        seen, q = set(start), deque(start)
        while q:
            cur = q.popleft()
            for nxt in self.inherits.get(cur, ()):
                if nxt == drop_role or (cur, nxt) in skip_edges or nxt in seen:
                    continue
                seen.add(nxt)
                q.append(nxt)
        return seen

    def effective_privs(self, role):
        out = []
        for r in [role, *sorted(self.up(role))]:
            for priv, kind, fq in self.grants.get(r, ()):
                out.append((priv, kind, fq, "Direct" if r == role else f"Inherited from {r}"))
        return out

    def issued_only_by(self, role):
        """Grants that go away with `role` because nobody else issued them.

        Snowflake revokes everything a role granted when you drop it. Ownership is the
        exception: that moves to whoever runs the DROP.
        """
        def gone(issuers):
            return {k for k, by in issuers.items() if by == {role}}

        privs = {(r, key) for r, key in gone(self.priv_issuers) if r != role and key[0] != "OWNERSHIP"}
        edges = {(a, b) for a, b in gone(self.edge_issuers) if role not in (a, b)}
        users = {(u, r) for u, r in gone(self.user_issuers) if r != role}
        return privs, edges, users

    def lost_privileges(self, before, after, dead=frozenset()):
        """Privileges the user had through `before` that nothing in `after` still gives them.

        `dead` holds (role, privilege) grants that disappear even though the role stays.
        """
        def survives(key):
            return any((r, key) not in dead for r in self.holders.get(key, set()) & after)

        candidates = {key for r in before - after for key in self.grants.get(r, ())}
        candidates |= {key for r, key in dead if r in before}
        # Owning an object covers every other privilege on it.
        return {key for key in candidates if not survives(key) and not survives(("OWNERSHIP", *key[1:]))}

    def paths(self, user, kind, fq):
        """Every chain of roles from a user to a role with a privilege on the object."""
        granting = defaultdict(list)
        for role, priv in self.by_object.get((kind, fq), ()):
            granting[role].append(priv)
        # Only walk roles that lead somewhere. Without this, a deep hierarchy takes forever.
        useful = set(granting)
        for role in granting:
            useful |= self.down(role)
        found = []

        def walk(role, trail):
            if role not in useful or len(found) >= MAX_PATHS:
                return
            trail = trail + [role]
            if role in granting:
                found.append((trail, sorted(granting[role])))
            for nxt in sorted(self.inherits.get(role, ())):
                if nxt not in trail:
                    walk(nxt, trail)

        for r in sorted(self.user_roles.get(user, set()) | {PUBLIC_ROLE}):
            walk(r, [])
        return found

    def object_access(self, kind, fq):
        """Users and roles that can reach one object, and what they can do to it."""
        user_privs, role_rows = defaultdict(set), []
        for role, priv in self.by_object.get((kind, fq), ()):
            role_rows.append((role, priv, "Direct"))
            for u in self.direct_users(role):
                user_privs[u].add(priv)
            for child in self.down(role):
                role_rows.append((child, priv, f"Inherited via {role}"))
                for u in self.direct_users(child):
                    user_privs[u].add(priv)
        return user_privs, role_rows

    # SQL text
    def role_ref(self, role):
        if self.rtype.get(role) == "DATABASE_ROLE" and "." in role:
            db, _, name = role.partition(".")
            return f"DATABASE ROLE {ident(db)}.{ident(name)}"
        return f"ROLE {ident(role)}"

    def object_ref(self, kind, fq):
        if kind == "ACCOUNT":
            return "ACCOUNT"
        db, schema, name = self.parts.get((kind, fq), (None, None, fq))
        label = kind.replace("_", " ")
        if kind in ("FUNCTION", "PROCEDURE") and db and schema:
            return f"{label} {ident(db)}.{ident(schema)}.{name}"  # signature is part of the name
        if db and schema and kind not in ("DATABASE", "SCHEMA"):
            return f"{label} {ident(db)}.{ident(schema)}.{ident(name)}"
        if kind == "SCHEMA" and db:
            return f"{label} {ident(db)}.{ident(name)}"
        return f"{label} {ident(name)}"

    def priv_sql(self, verb, role, priv, kind, fq):
        ref = self.object_ref(kind, fq)
        if priv == "OWNERSHIP":
            return f"-- OWNERSHIP on {ref} cannot be revoked. Transfer it: GRANT OWNERSHIP ON {ref} TO ROLE <new_owner> COPY CURRENT GRANTS;"
        note = "  -- check the argument signature" if kind in ("FUNCTION", "PROCEDURE") else ""
        if verb == "REVOKE":
            return f"REVOKE {priv} ON {ref} FROM {self.role_ref(role)};{note}"
        option = " WITH GRANT OPTION" if (role, (priv, kind, fq)) in self.with_option else ""
        return f"GRANT {priv} ON {ref} TO {self.role_ref(role)}{option};{note}"

    def drop_rollback(self, role, issued):
        """Script to put a dropped role back: ownership, its own grants, then the grants it issued."""
        privs, edges, users = issued
        own = [(k, f) for p, k, f in self.grants.get(role, ()) if p == "OWNERSHIP"]
        out = [f"CREATE {self.role_ref(role)};"]
        out += [f"GRANT OWNERSHIP ON {self.object_ref(k, f)} TO {self.role_ref(role)} COPY CURRENT GRANTS;" for k, f in own]
        out += [f"GRANT OWNERSHIP ON {self.role_ref(x)} TO {self.role_ref(role)} COPY CURRENT GRANTS;" for x in sorted(self.owned_roles.get(role, ()))]
        out += [self.role_grant_sql("GRANT", x, role) for x in sorted(self.inherits.get(role, ()))]
        out += [self.role_grant_sql("GRANT", role, x) for x in sorted(self.inherited_by.get(role, ()))]
        out += [self.role_grant_sql("GRANT", role, u, to_user=True) for u in sorted(self.role_users.get(role, ()))]
        out += [self.priv_sql("GRANT", role, p, k, f) for p, k, f in self.grants.get(role, ()) if p != "OWNERSHIP"]
        if privs or edges or users:
            out.append("-- Grants this role had issued to others:")
            out += [self.priv_sql("GRANT", r, *key) for r, key in sorted(privs)]
            out += [self.role_grant_sql("GRANT", b, a) for a, b in sorted(edges)]
            out += [self.role_grant_sql("GRANT", r, u, to_user=True) for u, r in sorted(users)]
        return out

    def role_grant_sql(self, verb, role, grantee, to_user=False):
        target = f"USER {ident(grantee)}" if to_user else self.role_ref(grantee)
        word = "FROM" if verb == "REVOKE" else "TO"
        return f"{verb} {self.role_ref(role)} {word} {target};"

    def drop_sql(self, role):
        return f"DROP {self.role_ref(role).replace('ROLE ', 'ROLE IF EXISTS ', 1)};"


@st.cache_resource(ttl=600, show_spinner="Building the access model...")
def build_model():
    grants = load_role_grants()
    user_grants = load_user_grants()
    notes = []
    try:
        users = load_users()
    except Exception as e:
        users = None
        notes.append(f"Couldn't read USERS, so user status checks are off ({type(e).__name__}).")
    try:
        roles = load_roles()
    except Exception:
        roles = None
    try:
        usage = load_usage()
    except Exception as e:
        usage = None
        notes.append(f"Couldn't read QUERY_HISTORY, so activity checks are off ({type(e).__name__}).")
    model = Model(grants, user_grants, users, roles, usage)
    model.notes = notes
    return model


try:
    M = build_model()
except Exception as e:
    st.error(
        "Could not read `SNOWFLAKE.ACCOUNT_USAGE`. Grant the app owner role "
        "`IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE` and reload."
    )
    st.exception(e)
    st.stop()


# --- Sidebar ---
with st.sidebar:
    st.header("RoleRadius")
    account_roles = [r for r in M.roles if M.rtype.get(r) == "ROLE"]
    detected = sorted((M.system_detected | {PUBLIC_ROLE}) & set(account_roles))
    with st.expander("Role settings", expanded=not M.roles_view_ok):
        if not M.roles_view_ok:
            st.warning("The ROLES view could not be read, so system roles were not detected. Pick them here.")
        SYSTEM_ROLES = set(st.multiselect(
            "Roles treated as system", account_roles, default=detected, key="system_roles",
            help="Detected from the account: account roles with no owning role. Everything else counts as a custom role."))
        manage_grants = M.holders.get(("MANAGE GRANTS", "ACCOUNT", "ACCOUNT"), set())
        # Security admins are system roles with MANAGE GRANTS, directly or inherited. Only count it when
        # a system role holds it. Otherwise one custom role with MANAGE GRANTS under SYSADMIN would
        # turn SYSADMIN into a security admin.
        system_holders = manage_grants & SYSTEM_ROLES
        ADMIN_ROLES = {r for r in SYSTEM_ROLES if system_holders & ({r} | set(M.up(r)))}
        # ACCOUNTADMIN sits on top of everything, so it inherits the most roles.
        TOP_ADMIN = max(sorted(ADMIN_ROLES or SYSTEM_ROLES - {PUBLIC_ROLE}), key=lambda r: len(M.up(r)), default=None)
        if TOP_ADMIN and not ADMIN_ROLES:
            ADMIN_ROLES = {TOP_ADMIN}
        # Where custom roles should roll up. In a standard account this lands on SYSADMIN.
        rollup_pool = sorted((set(M.inherits.get(TOP_ADMIN, ())) & SYSTEM_ROLES) - ADMIN_ROLES) if TOP_ADMIN else []
        rollup_default = max(rollup_pool, key=lambda r: len(M.up(r)), default=None)
        rollup_options = sorted(SYSTEM_ROLES - {PUBLIC_ROLE})
        ROLLUP_ROLE = st.selectbox(
            "Roll-up role for custom roles", rollup_options,
            index=rollup_options.index(rollup_default) if rollup_default in rollup_options else 0,
            key="rollup_role", help="Custom roles are expected to be granted, directly or indirectly, to this role.") if rollup_options else None
        st.caption(f"Account administrator: {TOP_ADMIN or 'not found'}. Security admins: {', '.join(sorted(ADMIN_ROLES)) or 'not found'}.")

    hide_system = st.toggle("Hide system roles", value=True, help="Hides " + (", ".join(sorted(SYSTEM_ROLES)) or "the system roles") + " from pickers and lists. They always stay in the calculations.")

    def visible(role):
        return (not hide_system) or role not in SYSTEM_ROLES

    role_options = [r for r in M.roles if visible(r)]
    selected_role = st.selectbox("Selected role", role_options, key="sel_role", help="Used by the Role explorer and Blast radius tabs.") if role_options else None
    window = st.select_slider("Activity window (days)", options=[30, 60, 90], value=90, help="A role or grant with no queries inside this window counts as idle.")
    watch_raw = st.text_input("Sensitive name patterns", value="SALAR, PAYROLL, PII, SSN", help="Comma separated. Objects whose name contains any of these appear on the Overview watchlist.")
    watch = [w.strip().upper() for w in watch_raw.split(",") if w.strip()]
    st.divider()
    if st.button("Refresh metadata"):
        st.cache_data.clear()
        st.cache_resource.clear()
        st.rerun()
    st.caption("ACCOUNT_USAGE lags real time by up to about 2-3 hours. Nothing leaves your account and nothing is changed: all SQL is generated as text.")
    for n in getattr(M, "notes", []):
        st.caption("Note: " + n)


def is_custom(role):
    # Roles inside the shared SNOWFLAKE database belong to Snowflake too. You can't drop those.
    return role not in SYSTEM_ROLES and not (M.rtype.get(role) == "DATABASE_ROLE" and role.startswith("SNOWFLAKE."))


def user_flag(u):
    if M.user_info and u not in M.user_info:
        return "Not in USERS"  # dropped, or too new for the view
    info = M.user_info.get(u, {})
    return "Disabled" if info.get("disabled") else ("Service" if info.get("type") not in (None, "PERSON") else "Active")


def usage_in_window():
    if M.usage is None:
        return None
    return M.usage[M.usage["LAST_USED"] >= M.now - pd.Timedelta(days=window)]


def days_ago(ts):
    ts = pd.to_datetime(clean(ts), utc=True, errors="coerce")
    return None if ts is None or pd.isna(ts) else int((M.now - ts).days)


# --- Findings ---
def build_findings():
    out = []

    def add(sev, title, why, df, sql=None):
        if df is not None and not df.empty:
            out.append({"sev": sev, "title": title, "why": why, "df": df.reset_index(drop=True), "sql": sql or []})

    info = M.user_info
    # Account administrator reach
    # Inherited counts too: a custom role that was granted ACCOUNTADMIN is just as powerful.
    admins = sorted(u for u in M.users_reaching(TOP_ADMIN) if not info.get(u, {}).get("disabled")) if TOP_ADMIN else []
    if admins and (len(admins) > 3 or len(admins) < 2):
        add("High" if len(admins) < 2 else "Medium",
            f"{len(admins)} user(s) can act as {TOP_ADMIN}",
            f"Snowflake recommends at least two {TOP_ADMIN} users for recovery, and as few beyond that as you can manage.",
            pd.DataFrame({"USER": admins, "STATUS": [user_flag(u) for u in admins]}))
    # Account administrator as default role
    rows = [u for u, i in info.items() if TOP_ADMIN and (i.get("default_role") or "").upper() == TOP_ADMIN.upper()]
    add("High", f"Users whose default role is {TOP_ADMIN}",
        "Every session these users open starts with full account control. Set a least-privilege default and switch up only when needed.",
        pd.DataFrame({"USER": sorted(rows)}),
        [f"ALTER USER {ident(u)} SET DEFAULT_ROLE = <least_privilege_role>;" for u in sorted(rows)])
    # Admins without MFA
    no_mfa = defaultdict(set)
    for r in ADMIN_ROLES:
        for u in M.users_reaching(r):
            i = info.get(u, {})
            if i.get("has_mfa") is False and i.get("type") == "PERSON" and not i.get("disabled"):
                no_mfa[u].add(r)
    add("High", "Human admins without MFA",
        f"People who can act as {' or '.join(sorted(ADMIN_ROLES))}, directly or through another role, and have no MFA set up.",
        pd.DataFrame([(u, ", ".join(sorted(rs))) for u, rs in sorted(no_mfa.items())], columns=["USER", "ADMIN_ROLES"]))
    # MANAGE GRANTS outside the security roles
    rows = [(r, "Yes" if M.users_reaching(r) else "No", len(M.users_reaching(r)))
            for r in sorted(M.holders.get(("MANAGE GRANTS", "ACCOUNT", "ACCOUNT"), ())) if r not in SYSTEM_ROLES]
    add("High", "MANAGE GRANTS held by a custom role",
        "A role with MANAGE GRANTS can grant or revoke any privilege in the account, including to itself.",
        pd.DataFrame(rows, columns=["ROLE", "HAS_USERS", "USERS"]),
        [M.priv_sql("REVOKE", r[0], "MANAGE GRANTS", "ACCOUNT", "ACCOUNT") for r in rows])
    # Grants to PUBLIC
    pub = M.obj[M.obj["GRANTEE"].eq(PUBLIC_ROLE) & ~M.obj["TABLE_CATALOG"].fillna("").eq("SNOWFLAKE") & ~M.obj["NAME"].eq("SNOWFLAKE")]
    add("Medium", f"Privileges granted to {PUBLIC_ROLE}",
        f"Every user in the account holds {PUBLIC_ROLE}, so these privileges reach everyone, including future users.",
        pub[["PRIVILEGE", "GRANTED_ON", "FQ"]].rename(columns={"FQ": "OBJECT"}),
        [M.priv_sql("REVOKE", PUBLIC_ROLE, p, k, f) for p, k, f in zip(pub["PRIVILEGE"], pub["GRANTED_ON"], pub["FQ"])])
    # Idle roles that still have users
    use = usage_in_window()
    if use is not None:
        used = set(use["ROLE_NAME"])
        rows = []
        for r in M.roles:
            if not is_custom(r) or M.rtype.get(r) != "ROLE":
                continue
            users = M.users_reaching(r)
            if users and r not in used and not (M.down(r) & used):
                rows.append((r, len(users), len(M.grants.get(r, ()))))
        add("Medium", f"Roles with users but no activity in {window} days",
            "Neither the role nor any role that inherits it ran a query as primary role in the window. Access nobody uses is risk with no upside.",
            pd.DataFrame(rows, columns=["ROLE", "USERS", "DIRECT_PRIVILEGES"]))
    # Custom roles not rolled up to the chosen system role
    rows = [(r, len(M.users_reaching(r)), len(M.grants.get(r, ())))
            for r in M.roles if ROLLUP_ROLE and is_custom(r) and M.rtype.get(r) == "ROLE" and ROLLUP_ROLE not in M.down(r)]
    add("Medium", f"Custom roles not rolled up to {ROLLUP_ROLE}",
        f"Objects owned by roles outside the {ROLLUP_ROLE} hierarchy cannot be managed by your system administrators.",
        pd.DataFrame(rows, columns=["ROLE", "USERS", "DIRECT_PRIVILEGES"]),
        [M.role_grant_sql("GRANT", r[0], ROLLUP_ROLE) for r in rows])
    # Disabled users still holding roles
    rows = [(u, r) for u, i in info.items() if i.get("disabled") for r in sorted(M.user_roles.get(u, ()))]
    add("Low", "Disabled users still holding roles",
        "Harmless while the user stays disabled, but the access returns the moment someone re-enables the account.",
        pd.DataFrame(rows, columns=["USER", "ROLE"]),
        [M.role_grant_sql("REVOKE", r, u, to_user=True) for u, r in rows])
    # Redundant direct grants
    rows = []
    for u, direct in M.user_roles.items():
        for r in sorted(direct):
            via = sorted(d for d in direct if d != r and is_custom(d) and r in M.up(d))
            if via:
                rows.append((u, r, ", ".join(via)))
    add("Low", "Redundant direct role grants",
        "The user already inherits this role through another role they hold, so the direct grant only adds clutter.",
        pd.DataFrame(rows, columns=["USER", "ROLE", "ALREADY_INHERITED_VIA"]),
        [M.role_grant_sql("REVOKE", r, u, to_user=True) for u, r, _ in rows])
    # Orphaned roles
    rows = [(r, M.rtype.get(r), len(M.down(r)), len(M.grants.get(r, ()))) for r in M.roles if is_custom(r) and not M.users_reaching(r)]
    add("Low", "Orphaned roles (no user can reach them)",
        "No user holds the role directly or through any inheriting role. Candidates to drop, once ownership of their objects is checked.",
        pd.DataFrame(rows, columns=["ROLE", "TYPE", "INHERITING_ROLES", "DIRECT_PRIVILEGES"]),
        ["-- Check SHOW GRANTS ON ROLE and owned objects before dropping."] + [M.drop_sql(r[0]) for r in rows])
    return sorted(out, key=lambda f: SEV_ORDER[f["sev"]])


def watchlist():
    if not watch:
        return pd.DataFrame()
    rows = []
    for (kind, fq) in M.by_object:
        name = fq.upper()
        if kind in ("TABLE", "VIEW", "MATERIALIZED_VIEW", "EXTERNAL_TABLE", "DYNAMIC_TABLE", "SEMANTIC_VIEW") and any(w in name for w in watch):
            users, role_rows = M.object_access(kind, fq)
            rows.append((fq, kind, len(users), len({r for r, _, _ in role_rows})))
    return pd.DataFrame(rows, columns=["OBJECT", "TYPE", "USERS_WITH_ACCESS", "ROLES_WITH_ACCESS"]).sort_values("USERS_WITH_ACCESS", ascending=False).head(MAX_WATCHLIST)


# --- Page ---
st.title("RoleRadius")
st.markdown('<div class="aa-sub">Who can reach what, what would break, and what nobody uses. Read-only, from ACCOUNT_USAGE.</div>', unsafe_allow_html=True)

tab_over, tab_role, tab_blast, tab_lookup, tab_idle, tab_changes = st.tabs(
    ["Overview", "Role explorer", "Blast radius", "Access lookup", "Unused access", "Recent changes"]
)

# --- Overview ---
with tab_over:
    findings = build_findings()
    counts = {s: sum(len(f["df"]) for f in findings if f["sev"] == s) for s in SEV_ORDER}
    tiles([
        ("High severity items", counts["High"], "high"),
        ("Medium severity items", counts["Medium"], "medium"),
        ("Low severity items", counts["Low"], "low"),
        ("Roles", len(M.roles)),
        ("Users with a role", len(M.user_roles)),
        ("Object privileges", len(M.obj)),
    ])
    st.subheader("Findings")
    if not findings:
        st.success("No findings. Every check passed on the current metadata.")
    for i, f in enumerate(findings):
        with st.expander(f"{f['sev'].upper()}  ·  {f['title']}  ·  {len(f['df'])}", expanded=(i == 0)):
            st.markdown(f'<span class="aa-sev {f["sev"].lower()}">{f["sev"]}</span> &nbsp; {html.escape(f["why"])}', unsafe_allow_html=True)
            show_df(f["df"])
            sql_block(f["sql"], "Suggested fix (review before running)")
            download(f["df"], re.sub(r"[^a-z0-9]+", "_", f["title"].lower()).strip("_"))

    st.subheader("Sensitive object watchlist")
    wl = watchlist()
    if wl.empty:
        st.info("No objects match the sensitive name patterns in the sidebar.")
    else:
        st.markdown('<div class="aa-note">Objects whose name matches a sidebar pattern, ranked by how many users can reach them. Open one in Access lookup for the full paths.</div>', unsafe_allow_html=True)
        show_df(wl)

# --- Role explorer ---
NODE_STYLE = {
    "system": ('#E2E8F0', '#475569'),
    "dbrole": ('#CCFBF1', '#0F766E'),
    "role": ('#F8FAFC', '#64748B'),
    "focus": ('#FDE68A', '#B45309'),
}


def role_graph(focus, max_edges):
    related = {focus} | set(M.up(focus)) | set(M.down(focus))
    if hide_system:
        related = {r for r in related if is_custom(r) or r == focus}
    edges = [(a, b) for a in sorted(related) for b in sorted(M.inherits.get(a, ())) if b in related]
    edges = sorted(edges, key=lambda e: focus not in e)[:max_edges]  # keep the selected role's own links when we hit the cap
    if not edges:
        return None, 0

    def q(name):
        return name.replace("\\", "\\\\").replace('"', '\\"')

    lines = ["digraph RBAC {", "  rankdir=TB; bgcolor=transparent; nodesep=0.3; ranksep=0.5;",
             '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=11, margin="0.14,0.07"];',
             '  edge [color="#94A3B8", arrowsize=0.7];']
    for r in sorted({n for e in edges for n in e}):
        kind = "focus" if r == focus else "system" if not is_custom(r) else "dbrole" if M.rtype.get(r) == "DATABASE_ROLE" else "role"
        fill, line = NODE_STYLE[kind]
        n = len(M.role_users.get(r, ()))
        label = q(r) + (f"\\n{n} user{'s' if n != 1 else ''}" if n else "")
        lines.append(f'  "{q(r)}" [label="{label}", fillcolor="{fill}", color="{line}", penwidth={2 if kind == "focus" else 1}];')
    lines += [f'  "{q(a)}" -> "{q(b)}";' for a, b in edges] + ["}"]
    return "\n".join(lines), len(edges)


with tab_role:
    if not selected_role:
        st.info("No roles match the current filter.")
    else:
        r = selected_role
        up, down = M.up(r), M.down(r)
        eff = M.effective_privs(r)
        st.subheader(r)
        st.caption("Database role" if M.rtype.get(r) == "DATABASE_ROLE" else "Account role")
        tiles([
            ("Direct users", len(M.direct_users(r))),
            ("Users who can reach it", len(M.users_reaching(r))),
            ("Roles it inherits", len(up)),
            ("Roles inheriting it", len(down)),
            ("Direct privileges", len(M.grants.get(r, ()))),
            ("Effective privileges", len({e[:3] for e in eff})),
        ])
        max_edges = st.slider("Max edges to draw", 10, 200, 80, key="max_edges")
        dot, n_edges = role_graph(r, max_edges)
        if dot is None:
            st.info("This role has no inheritance links to show.")
        else:
            try:
                st.graphviz_chart(dot, **_wide())
                st.caption("Arrows point from a role to the roles it inherits. Amber is the selected role, teal is a database role, grey is a system role.")
            except Exception:
                st.warning("Graph rendering is not available here. Showing the links as a table.")
                show_df(pd.DataFrame([(a, b) for a in sorted({r} | set(up) | set(down)) for b in sorted(M.inherits.get(a, ()))], columns=["ROLE", "INHERITS"]))

        c1, c2 = st.columns([1, 2])
        with c1:
            st.markdown("**Users**")
            rows = [(u, "Direct", user_flag(u)) for u in sorted(M.direct_users(r))]
            for d in sorted(down):
                rows += [(u, f"Via {d}", user_flag(u)) for u in sorted(M.direct_users(d))]
            show_df(pd.DataFrame(rows, columns=["USER", "HOW", "STATUS"]), height=320)
        with c2:
            st.markdown("**Privileges**")
            pdf = pd.DataFrame(eff, columns=["PRIVILEGE", "ON", "OBJECT", "SOURCE"])
            show_df(pdf, height=320)
            download(pdf, f"privileges_{re.sub(r'[^A-Za-z0-9]+', '_', r)}")

        with st.expander("Cleanup SQL for this role's direct privileges"):
            direct = M.grants.get(r, [])
            sql_block([M.priv_sql("REVOKE", r, p, k, f) for p, k, f in direct], "Revoke (review before running)")
            sql_block([M.priv_sql("GRANT", r, p, k, f) for p, k, f in direct if p != "OWNERSHIP"], "Rollback")
            if not direct:
                st.caption("This role holds no direct object privileges.")

# --- Blast radius ---
with tab_blast:
    if not selected_role:
        st.info("No roles match the current filter.")
    elif not is_custom(selected_role):
        st.info(f"{selected_role} is a system role, so there is nothing to simulate. Pick a custom role in the sidebar.")
    else:
        r = selected_role
        st.subheader(f"What breaks if you change {r}?")
        st.markdown('<div class="aa-note">A user only counts if they lose a privilege no other role gives them. Pick the role in the sidebar.</div>', unsafe_allow_html=True)
        grantees = [("role", g) for g in sorted(M.inherited_by.get(r, ()))] + [("user", u) for u in sorted(M.role_users.get(r, ()))]
        scenario = st.radio("Scenario", ["Drop the role", "Revoke it from one grantee"], horizontal=True, key="blast_scenario")
        sim, affected, dead, fix, rollback = {}, set(), set(), [], []
        if scenario == "Drop the role":
            dead, dead_edges, dead_users = issued = M.issued_only_by(r)
            sim = {"drop_role": r, "skip_edges": dead_edges, "skip_user_grants": dead_users}
            affected = M.users_reaching(r) | {u for u, _ in dead_users}
            for x in {role for role, _ in dead} | {parent for parent, _ in dead_edges}:
                affected |= M.users_reaching(x)
            fix = [M.drop_sql(r)]
            rollback = M.drop_rollback(r, issued)
            n_issued = len(dead) + len(dead_edges) + len(dead_users)
            if n_issued:
                st.warning(f"{r} issued {n_issued} grant(s) to other roles or users. Snowflake revokes those when you drop it, so they are counted below.")
            n_owned = sum(p == "OWNERSHIP" for p, _, _ in M.grants.get(r, ())) + len(M.owned_roles.get(r, ()))
            if n_owned:
                st.warning(f"{r} owns {n_owned} object(s) or role(s). Ownership moves to whichever role runs the DROP, so transfer it first.")
        elif not grantees:
            st.info("Nothing holds this role, so there is nothing to revoke it from.")
        else:
            pick = st.selectbox("Grantee", grantees, format_func=lambda g: f"{g[0].upper()}  {g[1]}", key="blast_grantee")
            if pick[0] == "user":
                sim, affected = {"skip_user_grants": {(pick[1], r)}}, {pick[1]}
            else:
                sim, affected = {"skip_edges": {(pick[1], r)}}, M.users_reaching(pick[1])
            fix = [M.role_grant_sql("REVOKE", r, pick[1], to_user=pick[0] == "user")]
            rollback = [M.role_grant_sql("GRANT", r, pick[1], to_user=pick[0] == "user")]

        if sim:
            rows, detail = [], {}
            for u in sorted(affected):
                before = M.effective_roles(u)
                after = M.effective_roles(u, **sim)
                lost = M.lost_privileges(before, after, dead)
                detail[u] = lost
                rows.append((u, user_flag(u), len(lost), len(before - after), "Loses access" if lost else "No change"))
            res = pd.DataFrame(rows, columns=["USER", "STATUS", "PRIVILEGES_LOST", "ROLES_LOST", "VERDICT"]).sort_values("PRIVILEGES_LOST", ascending=False)
            hit = int((res["PRIVILEGES_LOST"] > 0).sum()) if not res.empty else 0
            tiles([
                ("Users who lose access", hit, "high" if hit else ""),
                ("Users covered by another path", len(res) - hit),
                ("Roles inheriting it", len(M.down(r))),
                ("Distinct privileges lost", len(set().union(*detail.values())) if detail else 0),
            ])
            c1, c2 = st.columns([1, 1])
            with c1:
                st.markdown("**Per user**")
                show_df(res, height=340)
                download(res, "blast_radius")
            with c2:
                losers = [u for u in res["USER"] if detail[u]] if not res.empty else []
                st.markdown("**What exactly is lost**")
                if not losers:
                    st.success("Nobody loses a privilege. Every affected user is covered through another role.")
                else:
                    who = st.selectbox("User", losers, key="blast_user")
                    show_df(pd.DataFrame(sorted(detail[who]), columns=["PRIVILEGE", "ON", "OBJECT"]), height=268)
            sql_block(fix, "Change (review before running)")
            sql_block(rollback, "Rollback")

# --- Access lookup ---
with tab_lookup:
    st.subheader("Who can access this object, and how?")
    kinds = sorted({k for k, _ in M.by_object})
    if not kinds:
        st.info("No object privileges found.")
    else:
        c1, c2 = st.columns([1, 2])
        with c1:
            kind = st.selectbox("Object type", kinds, index=kinds.index("TABLE") if "TABLE" in kinds else 0, key="lk_kind")
        with c2:
            needle = st.text_input("Filter by name", placeholder="e.g. SALARIES or CUSTOMER", key="lk_needle").strip().upper()
        names = sorted(fq for k, fq in M.by_object if k == kind and (not needle or needle in fq.upper()))
        if not names:
            st.info("No matching objects.")
        else:
            if len(names) > 1000:
                st.caption(f"{len(names):,} matches. Showing the first 1,000, so narrow the filter.")
            fq = st.selectbox("Object", names[:1000], key="lk_obj")
            user_privs, role_rows = M.object_access(kind, fq)
            shown_roles = [x for x in role_rows if visible(x[0])]
            tiles([
                ("Users with access", len(user_privs)),
                ("Active human users", sum(1 for u in user_privs if user_flag(u) == "Active")),
                ("Roles with access", len({x[0] for x in role_rows})),
                ("Direct grants on the object", len(M.by_object[(kind, fq)])),
            ])
            c1, c2 = st.columns([1, 1])
            with c1:
                st.markdown("**Users**")
                udf = pd.DataFrame(
                    [(u, ", ".join(sorted(p)), user_flag(u), days_ago(M.user_info.get(u, {}).get("last_login"))) for u, p in sorted(user_privs.items())],
                    columns=["USER", "PRIVILEGES", "STATUS", "DAYS_SINCE_LOGIN"])
                show_df(udf, height=300)
                download(udf, "object_access_users")
            with c2:
                st.markdown("**Roles**")
                show_df(pd.DataFrame(sorted(set(shown_roles)), columns=["ROLE", "PRIVILEGE", "ACCESS"]), height=300)

            st.markdown("**Access paths**")
            if not user_privs:
                st.caption("No user reaches this object.")
            else:
                who = st.selectbox("Explain access for user", sorted(user_privs), key="lk_user")
                found = M.paths(who, kind, fq)
                rows_html = ""
                for trail, privs in found:
                    chips = f'<span class="aa-chip user">{html.escape(who)}</span>'
                    for step in trail:
                        chips += f'<span class="aa-arrow">&rarr;</span><span class="aa-chip">{html.escape(step)}</span>'
                    chips += f'<span class="aa-arrow">&rarr;</span><span class="aa-chip obj">{html.escape(", ".join(privs) + " on " + fq)}</span>'
                    rows_html += f'<div class="aa-path">{chips}</div>'
                st.markdown(rows_html, unsafe_allow_html=True)
                st.caption(f"{len(found)} path(s). Revoking one path leaves the others in place." + (" List capped." if len(found) >= MAX_PATHS else ""))

            with st.expander("Actual usage of this object (ACCESS_HISTORY, Enterprise Edition)"):
                if st.button(f"Check who queried it in the last {HISTORY_DAYS} days", key="lk_hist"):
                    try:
                        hist = load_object_access(fq)
                        if hist.empty:
                            st.info("No recorded access in the window.")
                        else:
                            show_df(hist)
                            never = sorted(set(user_privs) - set(hist["USER_NAME"]))
                            st.caption(f"{len(never)} user(s) hold access but did not query it: " + (", ".join(never[:40]) or "none"))
                    except Exception as e:
                        st.warning(f"ACCESS_HISTORY is not available to this app ({type(e).__name__}).")

            with st.expander("SQL to remove the direct grants on this object"):
                direct = M.by_object[(kind, fq)]
                sql_block([M.priv_sql("REVOKE", role, p, kind, fq) for role, p in direct], "Revoke (review before running)")
                sql_block([M.priv_sql("GRANT", role, p, kind, fq) for role, p in direct if p != "OWNERSHIP"], "Rollback")

# --- Unused access ---
with tab_idle:
    st.subheader(f"Access nobody used in the last {window} days")
    use = usage_in_window()
    if use is None:
        st.info("Query activity is not available to this app, so usage checks are off.")
    else:
        used_roles = set(use["ROLE_NAME"])
        used_pairs = set(zip(use["USER_NAME"], use["ROLE_NAME"]))
        last_by_pair = M.usage.groupby(["USER_NAME", "ROLE_NAME"])["LAST_USED"].max().to_dict()
        last_by_role = M.usage.groupby("ROLE_NAME")["LAST_USED"].max().to_dict()
        role_rows = []
        for r in M.roles:
            if not is_custom(r) or M.rtype.get(r) != "ROLE":
                continue
            if r in used_roles or (M.down(r) & used_roles):
                continue
            role_rows.append((r, len(M.users_reaching(r)), len(M.grants.get(r, ())), days_ago(last_by_role.get(r))))
        grant_rows = []
        for u, direct in sorted(M.user_roles.items()):
            for r in sorted(direct):
                if visible(r) and (u, r) not in used_pairs:
                    grant_rows.append((u, r, user_flag(u), days_ago(last_by_pair.get((u, r)))))
        tiles([
            ("Idle roles", len(role_rows), "medium" if role_rows else ""),
            ("Idle user-role grants", len(grant_rows), "medium" if grant_rows else ""),
            ("Roles active in window", len(used_roles)),
        ])
        st.markdown("**Idle roles**")
        st.markdown('<div class="aa-note">No query ran with this role, or with any role that inherits it, as primary role. A blank last-used value means no activity in the full 90 days loaded.</div>', unsafe_allow_html=True)
        rdf = pd.DataFrame(role_rows, columns=["ROLE", "USERS", "DIRECT_PRIVILEGES", "DAYS_SINCE_LAST_USE"])
        show_df(rdf)
        download(rdf, "idle_roles")

        st.markdown("**Idle user-role grants**")
        st.markdown('<div class="aa-note">The user holds the role directly but never used it as primary role in the window. They may still rely on it through secondary roles, so confirm before revoking.</div>', unsafe_allow_html=True)
        gdf = pd.DataFrame(grant_rows, columns=["USER", "ROLE", "STATUS", "DAYS_SINCE_LAST_USE"])
        show_df(gdf)
        download(gdf, "idle_user_role_grants")
        sql_block([M.role_grant_sql("REVOKE", r, u, to_user=True) for u, r, _, _ in grant_rows], "Revoke idle grants (review before running)")
        sql_block([M.role_grant_sql("GRANT", r, u, to_user=True) for u, r, _, _ in grant_rows], "Rollback")

# --- Recent changes ---
with tab_changes:
    st.subheader("What changed recently")
    days = st.slider("Look back (days)", 1, HISTORY_DAYS, 7, key="chg_days")
    cutoff = M.now - pd.Timedelta(days=days)
    g, ug = M.all_grants, M.all_user_grants

    def describe(df):
        is_role = df["GRANTED_ON"].isin(ROLE_KINDS) & df["PRIVILEGE"].eq("USAGE")
        return np.where(is_role, "Role " + df["TARGET"].astype(str), df["PRIVILEGE"].astype(str) + " on " + df["GRANTED_ON"].astype(str).str.replace("_", " ") + " " + df["FQ"].astype(str))

    # A grant that was added and revoked inside the window shows up twice, on purpose.
    # Short-lived access is exactly what you want to notice here.
    frames = []
    for col, label in (("CREATED_ON", "Granted"), ("DELETED_ON", "Revoked")):
        part = g[g[col] >= cutoff]
        if not part.empty:
            frames.append(pd.DataFrame({"WHEN": part[col], "CHANGE": label, "WHAT": describe(part), "TO": "Role " + part["GRANTEE"].astype(str), "BY": part["GRANTED_BY"]}))
        upart = ug[ug[col] >= cutoff]
        if not upart.empty:
            frames.append(pd.DataFrame({"WHEN": upart[col], "CHANGE": label, "WHAT": "Role " + upart["ROLE"].astype(str), "TO": "User " + upart["GRANTEE_NAME"].astype(str), "BY": upart["GRANTED_BY"] if "GRANTED_BY" in upart.columns else None}))
    if not frames:
        st.info(f"No grants or revokes in the last {days} day(s).")
    else:
        chg = pd.concat(frames, ignore_index=True).sort_values("WHEN", ascending=False)
        chg["WHEN"] = chg["WHEN"].dt.strftime("%Y-%m-%d %H:%M UTC")
        tiles([
            ("Grants added", int((chg["CHANGE"] == "Granted").sum())),
            ("Grants revoked", int((chg["CHANGE"] == "Revoked").sum())),
            ("Touching watchlist objects", int(chg["WHAT"].str.upper().apply(lambda s: any(w in s for w in watch)).sum()) if watch else 0, "high"),
        ])
        show_df(chg, height=460)
        download(chg, "recent_grant_changes")
        st.caption(f"Revoked grants older than {HISTORY_DAYS} days are not loaded.")
