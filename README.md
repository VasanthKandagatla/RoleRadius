# RoleRadius

An open-source access auditor for Snowflake. It answers three questions about your RBAC setup: who can reach what, what breaks if you change it, and what nobody is using.

It runs as a single Streamlit in Snowflake app. It is read-only, and nothing leaves your account.

## Why I built this

Cleaning up Snowflake roles is scary for a simple reason. You can see who inherits a role, but that doesn't tell you who gets hurt if you drop it. Half of those users usually have the same privilege through some other role and won't notice a thing. The other half will open a ticket on Monday.

Most grant-graph tools stop at the graph. I wanted the next step: simulate the change, and list the users who actually lose a privilege they can't get any other way.

## What it does

The app has six tabs.

**Overview** runs ten checks and ranks what it finds by severity. Examples: users whose default role is the account administrator, admins without MFA, `MANAGE GRANTS` held by a custom role, privileges granted to `PUBLIC`, roles no user can reach. Each finding comes with the SQL to fix it. There is also a watchlist for sensitive objects, driven by name patterns you set (`SALAR`, `PII`, and so on).

**Role explorer** shows one role: its inheritance graph, who holds it directly or through another role, and every privilege it ends up with.

**Blast radius** simulates dropping a role, or revoking it from one grantee. A user counts as impacted only if they lose a privilege that no other role gives them. Dropping a role also revokes the grants that role issued to others, so those are counted too, and you get a warning if the role owns anything. You get the change statement and a rollback script.

**Access lookup** takes an object and lists every user and role that can reach it. Pick a user and it shows each chain of roles that gets them there. On Enterprise Edition you can also check `ACCESS_HISTORY` to see who really queried the object in the last 90 days.

**Unused access** lists roles and user-role grants with no query activity in the last 30, 60 or 90 days.

**Recent changes** lists grants added and revoked in the last 1 to 90 days, including short-lived ones that were added and then removed.

Database roles are included. `PUBLIC` is treated as held by every user, because it is.

## Quickstart

You need a role that can create Streamlit apps and read the `SNOWFLAKE` database.

```sql
-- once, as ACCOUNTADMIN
GRANT IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE TO ROLE <app_owner_role>;
```

Then:

1. In Snowsight, create a new Streamlit app owned by `<app_owner_role>`.
2. Replace the starter code with the contents of [`rbac_auditor.py`](rbac_auditor.py).
3. Run it.

There are no extra packages to install. The first load takes a while on large accounts because it reads every active grant. After that, results are cached for ten minutes.

## Nothing is hard-coded to your account

The app doesn't carry a list of role names. On each run it works out:

- system roles: account roles with no owning role in `ACCOUNT_USAGE.ROLES`
- security admins: system roles that hold `MANAGE GRANTS`
- the account administrator: the security admin that inherits the most roles
- the roll-up role: the system role custom roles are expected to roll up to

Check these under "Role settings" in the sidebar the first time you run it. You can edit the system role list and the roll-up role there.

## How it stays safe

- It only runs `SELECT` against `SNOWFLAKE.ACCOUNT_USAGE`.
- It never executes DDL or DML. Every `REVOKE`, `GRANT` and `DROP` is printed as text for you to review and run yourself.
- Generated scripts quote identifiers where needed and come with a rollback.
- No external calls. Your metadata stays in your account.

One thing to watch: Streamlit in Snowflake runs with the app owner's rights. Anyone you share the app with can see every user, role and grant in the account, even if their own role can't. Share it with the people who do access reviews, not everyone.

## Known limits

I'd rather you read these here than find them the hard way.

- `ACCOUNT_USAGE` lags real time by up to two or three hours.
- Future grants and privileges granted directly to users are not included. If someone has a direct grant, Blast radius can say they lose access when they don't.
- Blast radius goes one level deep on grants a role issued. If those were passed on again with `WITH GRANT OPTION`, check the rest by hand.
- After a drop, the rollback script restores access, but the grants are re-issued by whoever runs it, not the original grantor.
- "Unused" is based on the primary role of each query. If someone relies on a role through secondary roles, it will look idle. Confirm before you revoke.
- Database roles are keyed as `DB.ROLE`. If one shows up without its links in Role explorer, open an issue with the shape of the row.
- Revoked grants older than 90 days are not loaded.
- `REVOKE` statements on functions and procedures are flagged, because the signature needs a manual check.

## Views it reads

`GRANTS_TO_ROLES`, `GRANTS_TO_USERS`, `USERS`, `ROLES`, `QUERY_HISTORY`, and optionally `ACCESS_HISTORY`.

## Contributing

Issues and pull requests are welcome. The most useful thing you can send is a case where the app gets your account wrong: a role classified badly, a `REVOKE` that wouldn't run, a finding that's noise in your setup.

On my list, not done yet: a sample-data mode so you can try it without a Snowflake account, and grant history beyond 90 days.

## License

MIT. See [LICENSE](LICENSE).

## Author

Built by [Vasanth Kandagatla](https://www.linkedin.com/in/vasanthkandagatla/). If it saves you a bad Monday, a star helps other people find it.
