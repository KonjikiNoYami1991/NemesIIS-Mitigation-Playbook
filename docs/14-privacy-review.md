# Privacy gate before every commit

Review both file contents **and Git metadata**:
- No real hostnames, domains, user names, directory names, private addresses, tenant identifiers, service names, passwords, secrets, certificates, cookies or machine keys.
- No real `web.config`, Apache VirtualHost, firewall rule, proxy mapping, raw logs, terminal transcript or screenshots.
- No infrastructure-specific timestamps or counts when they could identify an organization.
- Do not store raw key hashes or hashes of sensitive configurations.
- Use documentation-reserved domains (`example.com`) and documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) if an example needs addresses.
- Check `git diff --cached`, `git log -1 --format=fuller`, and `git remote -v` before push.
- This repository is public: what is pushed can be copied at once, and a later deletion does not take it back. In your own copy, private visibility does not replace this review.
- Check branch names, pull requests and issues too, and text that makes an environment recognisable without naming it.
