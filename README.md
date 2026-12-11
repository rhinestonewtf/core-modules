# Core Modules

**Rhinestone core modules for smart accounts**

Modules:

- **AutoSavings**: Automatically save a portion of received tokens into a vault
- **ColdStorageHook**: Secure your account by transforming it into cold storage for your assets
- **ColdStorageFlashloan**: Enable using the utility of your assets in cold storage through flashloans
- **DeadmanSwitch**: Secure your account by setting up a deadman switch
- **HookMultiPlexer**: Use multiple hooks based on granular conditions
- **MultiFactor**: Multiplex different validators to make your account more secure
- **OwnableExecutor**: Control your account from another account
- **OwnableValidator**: Own your account using an EOA or a set of EOAs
- **RegistryHook**: Use the Rhinestone Registry to ensure you only install secure modules
- **ScheduledOrders**: Automate swaps on a schedule
- **ScheduledTransfers**: Automate transfers on a schedule
- **SocialRecovery**: Recover your account using a set of trusted friends

## Using the modules

To use the modules in an application, head to our [sdk documentation](https://erc7579.com/tooling/module-sdk) for more information.

The deployed ColdStorageHook, HookMultiPlexer and RegistryHook are older than this source and are not redeployed: the deployed ColdStorageHook does not timelock delegatecalls, the deployed HookMultiPlexer trusts non-canonical execution calldata and skips target-selector hooks on calls without arguments, and the deployed RegistryHook checks only single executor calls. Deploy from source to get the fixed versions.

## Using this repo

To install the dependencies, run:

```bash
pnpm install
```

To build the project, run:

```bash
forge build
```

To run the tests, run:

```bash
forge test
```

## Contributing

For feature or change requests, feel free to open a PR, start a discussion or get in touch with us.

Maintained by [Rhinestone](https://www.rhinestone.dev), co-author of ERC-7579.
