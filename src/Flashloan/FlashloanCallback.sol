// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.25;

import { ERC7579ExecutorBase, ERC7579FallbackBase } from "modulekit/Modules.sol";
import { Execution } from "modulekit/module-bases/ERC7579ExecutorBase.sol";
import { FlashLoanType, IERC3156FlashBorrower, IERC3156FlashLender } from "modulekit/Interfaces.sol";
import { SentinelListLib } from "sentinellist/SentinelList.sol";
import { EIP712 } from "solady/utils/EIP712.sol";
import { SignatureCheckerLib } from "solady/utils/SignatureCheckerLib.sol";

/**
 * @title FlashloanCallback
 * @dev A base for flashloan callback modules
 * @author Rhinestone
 */
abstract contract FlashloanCallback is
    IERC3156FlashBorrower,
    ERC7579FallbackBase,
    ERC7579ExecutorBase,
    EIP712
{
    using SignatureCheckerLib for address;

    /*//////////////////////////////////////////////////////////////////////////
                            CONSTANTS & STORAGE
    //////////////////////////////////////////////////////////////////////////*/

    error TokenGatedTxFailed();
    error Unauthorized();

    struct TokengatedTx {
        address account;
        address lender;
        address borrower;
        FlashLoanType flashLoanType;
        address token;
        uint256 amount;
        uint256 fee;
        Execution[] executions;
        uint256 nonce;
    }

    bytes32 internal constant EXECUTION_TYPEHASH =
        keccak256("Execution(address target,uint256 value,bytes callData)");

    bytes32 internal constant TOKENGATED_TX_TYPEHASH = keccak256(
        "TokengatedTx(address account,address lender,address borrower,uint8 flashLoanType,"
        "address token,uint256 amount,uint256 fee,Execution[] executions,uint256 nonce)"
        "Execution(address target,uint256 value,bytes callData)"
    );

    mapping(address account => mapping(address lender => uint256 nonces)) public nonce;

    /*//////////////////////////////////////////////////////////////////////////
                                     CONFIG
    //////////////////////////////////////////////////////////////////////////*/

    /**
     * Called when the module is installed on a smart account
     *
     * @param data The data passed during installation
     */
    function onInstall(bytes calldata data) external virtual;

    /**
     * Called when the module is uninstalled from a smart account
     *
     * @param data The data passed during uninstallation
     */
    function onUninstall(bytes calldata data) external virtual;

    /**
     * Check if the module is initialized on a smart account
     *
     * @param smartAccount The smart account address
     *
     * @return True if the module is initialized
     */
    function isInitialized(address smartAccount) external view virtual returns (bool);

    /**
     * Get the EIP-712 hash of the flashloan transaction
     *
     * @param tokengatedTx The flashloan transaction to be signed by the account
     *
     * @return The hash of the flashloan transaction
     */
    function getTokengatedTxHash(TokengatedTx memory tokengatedTx) public view returns (bytes32) {
        uint256 length = tokengatedTx.executions.length;
        bytes32[] memory executionHashes = new bytes32[](length);
        for (uint256 i; i < length; i++) {
            Execution memory execution = tokengatedTx.executions[i];
            executionHashes[i] = keccak256(
                abi.encode(
                    EXECUTION_TYPEHASH,
                    execution.target,
                    execution.value,
                    keccak256(execution.callData)
                )
            );
        }

        return _hashTypedData(
            keccak256(
                abi.encode(
                    TOKENGATED_TX_TYPEHASH,
                    tokengatedTx.account,
                    tokengatedTx.lender,
                    tokengatedTx.borrower,
                    tokengatedTx.flashLoanType,
                    tokengatedTx.token,
                    tokengatedTx.amount,
                    tokengatedTx.fee,
                    keccak256(abi.encodePacked(executionHashes)),
                    tokengatedTx.nonce
                )
            )
        );
    }

    /*//////////////////////////////////////////////////////////////////////////
                                     MODULE LOGIC
    //////////////////////////////////////////////////////////////////////////*/

    /**
     * Check if the callback sender is allowed
     */
    modifier onlyAllowedCallbackSender() {
        if (!_isAllowedCallbackSender()) revert Unauthorized();
        _;
    }

    /**
     * Check if the callback sender is allowed
     */
    function _isAllowedCallbackSender() internal view virtual returns (bool);

    /**
     * Called to execute the flashloan
     *
     * @param borrower The initiator of the flashloan
     * @param token The token address
     * @param amount The token ID or amount
     * @param fee The fee charged by the lender
     * @param data The data passed during flashloan
     *
     * @return The hash of the flashloan transaction
     */
    function onFlashLoan(
        address borrower,
        address token,
        uint256 amount,
        uint256 fee,
        bytes calldata data
    )
        external
        onlyAllowedCallbackSender
        returns (bytes32)
    {
        // decode the data
        (FlashLoanType flashLoanType, bytes memory signature, Execution[] memory executions) =
            abi.decode(data, (FlashLoanType, bytes, Execution[]));
        // get the hash and increment the nonce
        address lender = _msgSender();
        bytes32 hash = getTokengatedTxHash(
            TokengatedTx({
                account: msg.sender,
                lender: lender,
                borrower: borrower,
                flashLoanType: flashLoanType,
                token: token,
                amount: amount,
                fee: fee,
                executions: executions,
                nonce: nonce[msg.sender][lender]++
            })
        );
        // check the signature
        bool validSig = address(msg.sender).isValidSignatureNow(hash, signature);
        // if the signature is invalid, revert
        if (!validSig) revert TokenGatedTxFailed();
        // execute the flashloan

        _execute(executions);
        uint256 approval = flashLoanType == FlashLoanType.ERC721 ? amount : amount + fee;
        _execute(
            address(token), 0, abi.encodeWithSignature("approve(address,uint256)", lender, approval)
        );

        // return the hash
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }

    /*//////////////////////////////////////////////////////////////////////////
                                     METADATA
    //////////////////////////////////////////////////////////////////////////*/

    /**
     * Returns the version of the module
     *
     * @return version of the module
     */
    function version() public pure virtual returns (string memory) {
        return "1.0.0";
    }

    /**
     * Returns the name of the module
     *
     * @return name of the module
     */
    function name() public pure virtual returns (string memory) {
        return "FlashloanCallback";
    }

    /**
     * Returns the type of the module
     *
     * @param typeID type of the module
     *
     * @return true if the type is a module type, false otherwise
     */
    function isModuleType(uint256 typeID) external pure virtual override returns (bool) {
        return typeID == TYPE_EXECUTOR || typeID == TYPE_FALLBACK;
    }

    /**
     * Returns the EIP-712 domain name and version
     */
    function _domainNameAndVersion()
        internal
        pure
        override
        returns (string memory, string memory)
    {
        return (name(), version());
    }
}
