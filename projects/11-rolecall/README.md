# rolecall

Who can do what in an AWS account, and who can make himself an admin? In AWS, often nobody has to break in. Somebody has a
permission that looks small, and with it he can give himself all others. In a list of 200 policies, no person sees this.

rolecall reads a file that the owner of the account has saved. It never contacts AWS, and it never asks for a key. So a
hole in rolecall cannot change anything in the account.

**In progress.** This is the first part: read the whole account, or refuse it. The questions come next in the
[roadmap](../../ROADMAP.md): "may Bob do this?", dangerous permissions, and the shortest path to admin.

Everybody in this account is invented. `tests/accounts.py` makes it, and the account numbers are from the documentation of AWS.

```console
$ python tests/accounts.py account.json
$ rolecall show account.json
account 123456789012: 4 users, 2 groups, 3 roles, 4 managed policies

user alice
  in group    admins

user bob
  in group    developers
  limited by  arn:aws:iam::123456789012:policy/no-iam v1, 1 statement

user backup-job
  own policy  write-backups, 1 statement

user old-intern
  nothing     no policy and no group

group admins
  policy      arn:aws:iam::aws:policy/AdministratorAccess v1, 1 statement

group developers
  policy      arn:aws:iam::123456789012:policy/deploy v2, 2 statements

role web-server
  trusts      Service ec2.amazonaws.com
  policy      arn:aws:iam::123456789012:policy/read v1, 1 statement

role github-deploy
  trusts      Federated arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com (2 conditions)
  policy      arn:aws:iam::123456789012:policy/deploy v2, 2 statements

role auditor
  trusts      AWS 111122223333
  policy      arn:aws:iam::123456789012:policy/read v1, 1 statement
```

This is already worth reading. `old-intern` has nothing, so why is he still there? Bob has a limit (a *permissions boundary*):
he can only do what his group allows **and** the limit allows. And somebody from another account, `111122223333`, can
become `auditor`.

## Install

```bash
cd projects/11-rolecall
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Python 3.11 or newer. rolecall has no dependencies.

## Save your own account

Somebody with the permission `iam:GetAccountAuthorizationDetails` does this once. It only reads.

```bash
(umask 077; aws iam get-account-authorization-details > account.json)
rolecall show account.json
```

Or without a file on the disk: `aws iam get-account-authorization-details | rolecall show -`

**This file is a map for an attacker.** It says who is an admin and how to get there. `umask 077` means that only you can read
it. Never put it into Git, and delete it when you are done.

| Exit code | Meaning |
|---|---|
| 0 | The whole account was read |
| 2 | Usage error |
| 3 | The file cannot be used, and then nothing is printed. Or there is a warning, because something could be missing |

1 is not used, because Python says 1 when a program crashes.

## Half an account looks safe

If a tool sees only a part, it says "nobody is admin", and the admin is in the other part. So the most important question of
this first part is: is this really everything?

| What is wrong | What rolecall does |
|---|---|
| The file is only the first page (`--max-items`, `--no-paginate`) | Error |
| The download stopped in the middle | Error |
| A user has a policy or is in a group, and it is not in the file (`--filter`) | Error |
| One of the four lists is missing (`--query`) | Error |
| `--filter` without `Role`. No name is missing, it only looks like an account without roles | Warning. AWS writes next to each policy how many have it, and rolecall counts too |
| A field that rolecall does not know | Warning. Permissions boundaries were once new too, and an old tool did not see the limit |

The first line is harder than it looks. AWS says `"IsTruncated": true` if there is more, and a tool could only look for this.
But with `--max-items`, the command line of AWS removes this field, and writes a `NextToken` at the end. I found this by
trying the real command line:

```console
$ aws iam get-account-authorization-details --max-items 2 | jq -c 'keys'
["GroupDetailList","NextToken","Policies","RoleDetailList","UserDetailList"]
$ aws iam get-account-authorization-details --max-items 2 | rolecall show -
rolecall: cannot use '-': this is only a part of the account. Save it again without --max-items and --no-paginate
```

## Half a policy is worse

A policy is a small language, and one word can turn the meaning around. So nothing is skipped. What rolecall does not
understand is an error, and it says where.

| In the policy | Why it is an error |
|---|---|
| `"Effect": "Deny", "Effect": "Allow"` | Python takes the last one and says nothing. Then the `Deny` is gone |
| `aws:SourceIp` and `AWS:sourceip` in the same condition | For AWS, this is the same name. So it is the same problem in a hidden form |
| `NotActoin`, `condition` | Who ignores an unknown word sees another policy than AWS |
| `Action` and `NotAction` together | One of them would be lost |
| `"NotAction": []` | It could mean "every action that exists" |
| `"Effect": "allow"` | Only `Allow` and `Deny` are in the description of AWS. I do not guess what it does with others |
| A `Principal` in the policy of a user | A policy for Alice could say that it is about Bob |
| A policy with two versions in force, or none | Nobody knows which one is right |

These are no errors, and they are kept:

- **No `Version`.** Then AWS takes the old language from 2008, and there `${aws:username}` is not a variable but only text.
- **Old versions.** AWS keeps up to five versions of a policy. `deploy` above is at `v2`, and `v1` allowed everything.
  Who may switch versions (`iam:SetDefaultPolicyVersion`) can bring it back.
- **`false` and `10` in a condition**, without quotation marks. They mean `"false"` and `"10"`.

## How it works

1. **`reader.py`** reads JSON strictly. It knows nothing about AWS.
2. **`policy.py`** makes typed statements out of a policy. `NotAction` is not another list, but the same list with
   `inverted=True`. So later code cannot forget it.
3. **`account.py`** reads the users, groups, roles and policies, and looks if everything that is named is really there.
4. **`show.py`** prints it. Names come from other people, so `\n` and codes for the terminal are always visible as text.

## Checked against

I have no AWS account, so I never compared it with the real AWS. What I did:

- The real command line of AWS (1.46.3) talked to [moto](https://github.com/getmoto/moto), a copy of AWS on my own computer. I
  put the example into it, saved it in eight ways (with `--max-items`, with different `--filter`, ...), and read each file.
  The complete one gave the same output as above, except for two things. moto forgets the limit of a user, so the line
  `limited by` was missing. And moto has all policies of Amazon in it.
- These are 1,644 real policies, with 11 MB. All of them can be read, without an error and without a warning.
- An account with 5,000 users, 5,000 roles and 3,000 policies (188 MB) needs 3 seconds and 620 MB of memory.

## Limits

- **A doubled word can be lost before rolecall sees it.** The command line of AWS also uses Python. I saved a policy with
  `"Action": "iam:*", "Action": "s3:GetObject"`, and in the export there was only `s3:GetObject`. AWS does not
  allow such policies any more. But it
  [still follows old ones](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_policies.html), and then **both** actions
  count. So the export shows too little, and nobody warns you. `aws iam get-user-policy --debug` also prints the original text.
- The file does not have everything. Organization policies (SCPs), policies of buckets and other resources, and MFA are not in it.
- An empty list in a policy is always an error. I could not confirm what AWS does with each of them.
- rolecall cannot see that a limit is missing in the file. It would say that somebody can do more than he really can.
- With `--filter`, a role without any managed policy can be missing, and nobody notices it. Save the account without it.
- If somebody changes the account while you save it, the numbers may not fit. Save it again.
- Who can change the file can write anything into it. It is not signed.
- A file with 157 MB that was made to be difficult needed 22 seconds and 4.4 GB of memory. More than 200 MB is an error.

## Tests

```bash
../../scripts/check.sh 11-rolecall
```

One test removes each field of the example, one after the other. There must be an error or a warning, or it makes no
difference. Another one puts wrong values into each place. It found a real mistake: a limit with an empty name was the same as
no limit.

I also broke the code in 618 small ways, and the tests notice 568 of them. In the first round it was 559, and one of the gaps was
real: nobody had tested a role that has a limit. The other 50 are mostly words in messages, and changes that make no difference.
