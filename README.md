# SPSWakeUp

![Latest release date](https://img.shields.io/github/release-date/luigilink/SPSWakeUp.svg?style=flat)
![Total downloads](https://img.shields.io/github/downloads/luigilink/SPSWakeUp/total.svg?style=flat)  
![Issues opened](https://img.shields.io/github/issues/luigilink/SPSWakeUp.svg?style=flat)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](CODE_OF_CONDUCT.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**SPSWakeUp** is a PowerShell tool that warms up a SharePoint Server farm. It opens the Central Administration pages and the site collections with web requests, so that the first user does not wait for the application pools to compile their pages. It runs as a scheduled task created by the script, on PowerShell 5.1, with an optional PowerShell 7 worker for faster parallel requests.

Compatible with **SharePoint Server Subscription Edition**.

> SharePoint Server 2016 and 2019 reached end of support on **14 July 2026**.
> Customers still running SharePoint Server 2016 or 2019 must stay on
> [SPSWakeUp v4.2.4](https://github.com/luigilink/SPSWakeUp/releases/tag/v4.2.4).

> Install and run SPSWakeUp on the Web Front End (WFE) servers only.
> Do not run it on a server with the Search MinRole.

## Quick links

- 📦 [Latest release](https://github.com/luigilink/SPSWakeUp/releases/latest)
- 📖 [Documentation (Wiki)](https://github.com/luigilink/SPSWakeUp/wiki)
- 🚀 [Getting Started](https://github.com/luigilink/SPSWakeUp/wiki/Getting-Started)
- ✅ [Prerequisites](https://github.com/luigilink/SPSWakeUp/wiki/Prerequisites)
- 📖 [Usage](https://github.com/luigilink/SPSWakeUp/wiki/Usage)
- 🩺 [Troubleshooting](https://github.com/luigilink/SPSWakeUp/wiki/Troubleshooting)
- 🧩 [Repository and Build](https://github.com/luigilink/SPSWakeUp/wiki/Repository-and-Build)
- 📝 [Changelog](CHANGELOG.md)
- 🤝 [Contributing](.github/CONTRIBUTING.md)
