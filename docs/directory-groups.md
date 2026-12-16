# The groups of a sign-in, read from Active Directory (1.0.196)

Every sign-in against a directory - a password, a Kerberos ticket, a certificate, the enrolment
pages - asks it which groups the account is in, nested groups too
(`Directory.groups_of`, `acmelib/engine/070_a_directory_as_the.py`). The whole list is needed,
not a yes or a no: the role comes from the groups named in Settings, and the list is kept with
the account (`group_list`) for the teams, "View the pages as" and the person's card.

## How it is asked

Up to 1.0.195: one search of the whole domain with Active Directory's in-chain rule,

    base   = DC=firm,DC=cz          scope = subtree
    filter = (&(objectClass=group)(member:1.2.840.113556.1.4.1941:=<the account's DN>))

which makes a domain controller walk the chain of every group in the domain - seconds on a
domain of thousands of groups, at each sign-in.

From 1.0.196 the groups are walked up from the account, one level at a time:

    level 1: (&(objectClass=group)(member=<the account's DN>))
    level 2: (&(objectClass=group)(|(member=<group 1>)(member=<group 2>)...))   40 DNs a search
    ...      until a level finds no group not seen yet

An equality on `member` is read from the index of AD's link table: milliseconds a level. The
groups are the same - each group under the root of the domain whose members hold the account at
any depth; a loop of groups ends (each group is asked once); a DN is compared whatever the case
of its letters; values go on the wire as BER, so brackets, stars, backslashes and commas in a
name need no escaping.

**The old search is taken** when the walk cannot finish as it should - nested deeper than 40
levels, more than 5000 groups, or a search the directory refuses - with a warning in the log
(`the groups of ... were asked the old way`) once an hour. A directory that does not answer is
said as before (never "in no group").

Unchanged: the **primary group** (`primaryGroupID`, usually *Domain Users*) is in neither answer -
AD never lists it in `member` - so a role or team named by it still matches nobody; groups of
another domain of the forest are not seen (neither way asks the Global Catalog); with nested
groups off, `memberOf` read with the account is used, ranged values too.

## Kept

The groups of an account are kept **60 s** (`CACHE_S`), the account itself **15 s**
(`USER_CACHE_S`) - a Kerberos or certificate sign-in that asks twice asks the directory once.
Past 5000 entries the oldest tenth goes (`_cache_trim`); before 1.0.196 the whole cache was
emptied, and every sign-in went to the directory together.

Tests: `test/test_dir_group_walk.py` - the walk against the old search on the same directory
(every person of `test/mockldap.py`, five levels across OUs with a loop, odd names, another
case, nobody's groups, a chain 30 deep beside 300 groups and 400 others, the fall back, the
cache).
