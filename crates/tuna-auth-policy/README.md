# tuna-auth-policy

Pure allowlist, admin and group-membership decisions for tuna-auth. No I/O,
no dependencies. `tuna-idbroker` takes all of these decisions from this crate.

> Nothing here is enabled in any image until the security review in
> tuna-os/tuna-desktop#1695.

## Contract for the broker

1. **Rules.** Parse the `allow` and `admin` rules from `/etc/tuna/auth.d` with
   `tuna_auth_policy::Rule::parse(&str) -> Result<Rule, RuleError>`. The
   grammar is `anyone`, `owner`, `user:<login>`, `domain:<d>`, `hd:<d>` and
   `group:<name>`. The broker-skeleton config in PR #3 has its own `Rule`
   (Anyone/User/Domain/Group). Replace it with this crate's `Rule` so that
   `owner` and `hd:` work.
2. **Sign-in.** Gate every sign-in with
   `allowed(rules: &[Rule], claims: &Claims, owner: Option<&str>) -> bool`.
   An empty allow list means nobody may sign in.
3. **Admin and userdb.** Serve `io.systemd.UserDatabase` `GetMemberships` from
   `admin_memberships(admin_rules: &[Rule], claims: &Claims, owner: Option<&str>) -> Vec<Membership>`,
   filtered with
   `filter_memberships<'a>(all: &'a [Membership], user_name: Option<&str>, group_name: Option<&str>) -> Vec<&'a Membership>`.
   Map an empty result to `NoRecordFound`. Admin means membership of `wheel`
   (`ADMIN_GROUP`), which polkit already treats as admin through the distro's
   rule. tuna-auth ships no rule that grants admin.
4. **Editing the config.** Changes to `/etc/tuna/auth.d` go only through the
   polkit action `org.tunaos.auth.manage-config`, defined in
   [`data/polkit-1`](../../data/polkit-1).
5. **Portal grants** are out of scope. They belong to tuna-os/tuna-desktop#1548.
6. **Enablement.** None of this is enabled in any image until the
   tuna-os/tuna-desktop#1695 security review is done.
7. **One owner per domain (SSSD coexistence, C5).** Before
   each start, the unit's privileged pre-start check
   (`tuna-idbroker --check-config --sssd-dir /etc/sssd`), not the running
   broker, reads `/etc/sssd/sssd.conf` and `/etc/sssd/conf.d/*.conf` (missing
   files mean no SSSD) and calls
   `check_sssd_overlap(sssd_conf: &str, provider_domains: &[S]) -> Result<(), DomainConflict>`
   for each file with every domain the providers own. On `Err` it logs one
   error naming every conflicting domain, and the broker does not start. SSSD's names are the
   `[sssd] domains=` list and, per `[domain/X]` section, `X`, `ipa_domain`,
   `ad_domain`, `krb5_realm` and `dns_discovery_domain`. Comparison ignores
   case and a trailing dot. Unparsable lines are skipped, not fatal. See
   [docs/test-plan-sssd.md](../../docs/test-plan-sssd.md).
