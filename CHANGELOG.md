# Changelog

## [0.2.0](https://github.com/cailloumajor/factory-backend/compare/v0.1.1...v0.2.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* /auth/sso now requires POST instead of GET.

### Features

* add admin directory search route ([7dd4e3b](https://github.com/cailloumajor/factory-backend/commit/7dd4e3b2ac30e1cb9030685e364f76c61dcabdc1))
* add admin user access history route ([2c8f552](https://github.com/cailloumajor/factory-backend/commit/2c8f5525beb070a9a59f5cabf5135811e9708fbf))
* add admin user details route ([2b6da8b](https://github.com/cailloumajor/factory-backend/commit/2b6da8b8e8d282aec6b46de9968c3a93dfe51f5a))
* add admin user update route ([4905b8b](https://github.com/cailloumajor/factory-backend/commit/4905b8b6d6f7a1f59843e7ac627c16605d159e4b))
* add admin users list route ([9bc0073](https://github.com/cailloumajor/factory-backend/commit/9bc00736cdd12e21af4eade9a96c2916d47cd8c3))
* add badge login ([246201d](https://github.com/cailloumajor/factory-backend/commit/246201db1b065f39c9c3ab4e3796eb0ffd4f5699))
* cap badge roles and register users at first badge login ([04bd68c](https://github.com/cailloumajor/factory-backend/commit/04bd68c2ef427709db885622b7ed7328b2d3679c))
* enable CSRF protection and switch SSO login to POST ([56aa077](https://github.com/cailloumajor/factory-backend/commit/56aa07748fad861c58b7ec0e4d26dcb4fae7d28f))


### Bug Fixes

* **deps:** update rust to v1.101.0 ([69b36d6](https://github.com/cailloumajor/factory-backend/commit/69b36d6a426283b36d639ced32d9e990855c4f06))

## [0.1.1](https://github.com/cailloumajor/factory-backend/compare/v0.1.0...v0.1.1) (2026-12-17)


### Features

* add /auth/me route ([b3ab709](https://github.com/cailloumajor/factory-backend/commit/b3ab709a3fae0abcecb244c98d331f0d0f1715bc))
* add ClickHouse and migrations ([9ee985b](https://github.com/cailloumajor/factory-backend/commit/9ee985b6011182e56fcdfe017be8e19219ea2d0c))
* add ClickHouse client ([3bf5333](https://github.com/cailloumajor/factory-backend/commit/3bf5333a4c0da1f53799e18977b4ae30ba41f82d))
* add Docker image ([c143e64](https://github.com/cailloumajor/factory-backend/commit/c143e64dc2294904ea540e3903592d0133265609))
* check migrations state at start ([a284184](https://github.com/cailloumajor/factory-backend/commit/a28418494ab5d0b61a3887622b08970e89f13107))
* implement SPNEGO part of SSO route ([b3fb48f](https://github.com/cailloumajor/factory-backend/commit/b3fb48f39102b78ff8fd5fddaa0545d83168c975))
* implement SSO login with LDAP directory and application access ([bf65bda](https://github.com/cailloumajor/factory-backend/commit/bf65bdac44f81ef46ec8983f7b9b9a20b526fe99))
* scaffold the project ([fdaba0e](https://github.com/cailloumajor/factory-backend/commit/fdaba0e05b55012c4fbd2694478ed31d1836ac1f))


### Bug Fixes

* record the Kerberos packages in the Docker image dpkg status ([d6f33c8](https://github.com/cailloumajor/factory-backend/commit/d6f33c8e10002443cdd3828dda8a9d0023297431))
* set cache-control header for all routes and for auth routes ([403642f](https://github.com/cailloumajor/factory-backend/commit/403642fbec4ff26f84f2d881cbcfc63d77cc456f))


### Performance Improvements

* use jemalloc as global allocator ([d83f2e3](https://github.com/cailloumajor/factory-backend/commit/d83f2e3ec79d390efd33b9895461134cfc627c00))
