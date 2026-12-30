// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import { BaseTest } from "test/Base.t.sol";
import {
    ColdStorageFlashloan, FlashloanCallback
} from "src/ColdStorageHook/ColdStorageFlashloan.sol";
import { IERC7579Account } from "modulekit/accounts/common/interfaces/IERC7579Account.sol";
import { IModule as IERC7579Module } from "modulekit/accounts/common/interfaces/IERC7579Module.sol";
import { IERC20 } from "forge-std/interfaces/IERC20.sol";
import { ModeLib } from "modulekit/accounts/common/lib/ModeLib.sol";
import { Execution, ExecutionLib } from "modulekit/accounts/erc7579/lib/ExecutionLib.sol";
import { FlashLoanType } from "modulekit/Interfaces.sol";
import { ECDSA } from "solady/utils/ECDSA.sol";

contract ColdStorageFlashloanTest is BaseTest {
    /*//////////////////////////////////////////////////////////////////////////
                                    CONTRACTS
    //////////////////////////////////////////////////////////////////////////*/

    ColdStorageFlashloan internal module;

    /*//////////////////////////////////////////////////////////////////////////
                                    VARIABLES
    //////////////////////////////////////////////////////////////////////////*/

    uint256 internal constant SIGNER_KEY = 0xA11CE;

    address[] _whitelist;
    bytes[] internal _executed;

    /*//////////////////////////////////////////////////////////////////////////
                                      SETUP
    //////////////////////////////////////////////////////////////////////////*/

    function setUp() public virtual override {
        BaseTest.setUp();
        module = new ColdStorageFlashloan();

        _whitelist = new address[](2);
        _whitelist[0] = address(this);
        _whitelist[1] = address(3);
    }

    /*//////////////////////////////////////////////////////////////////////////
                                      TESTS
    //////////////////////////////////////////////////////////////////////////*/

    function test_OnInstallRevertWhen_DataIsNotEmpty() public whenModuleIsIntialized {
        // it should revert
        module.onInstall(abi.encode(_whitelist));

        vm.expectRevert();
        module.onInstall(abi.encode(_whitelist));
    }

    function test_OnInstallWhenDataIsEmpty() public whenModuleIsIntialized {
        // it should return
        module.onInstall(abi.encode(_whitelist));

        module.onInstall("");
    }

    function test_OnInstallWhenModuleIsNotIntialized() public {
        // it should set the whitelist
        module.onInstall(abi.encode(_whitelist));

        address[] memory whitelist = module.getWhitelist(address(this));
        assertEq(whitelist.length, _whitelist.length);
    }

    function test_OnUninstallShouldRemoveTheWhitelist() public {
        // it should remove the whitelist
        test_OnInstallWhenModuleIsNotIntialized();

        module.onUninstall("");

        address[] memory whitelist = module.getWhitelist(address(this));
        assertEq(whitelist.length, 0);
    }

    function test_IsInitializedWhenModuleIsNotIntialized() public {
        // it should return false
        bool initialized = module.isInitialized(address(this));
        assertFalse(initialized);
    }

    function test_IsInitializedWhenModuleIsIntialized() public {
        // it should return true
        test_OnInstallWhenModuleIsNotIntialized();

        bool initialized = module.isInitialized(address(this));
        assertTrue(initialized);
    }

    function test_AddAddressRevertWhen_ModuleIsNotIntialized() public {
        // it should revert
        vm.expectRevert();
        module.addAddress(address(5));
    }

    function test_AddAddressWhenModuleIsIntialized() public {
        // it should add the address to the whitelist
        test_OnInstallWhenModuleIsNotIntialized();

        address[] memory prevWhitelist = module.getWhitelist(address(this));

        module.addAddress(address(5));

        address[] memory whitelist = module.getWhitelist(address(this));
        assertEq(whitelist.length, prevWhitelist.length + 1);
    }

    function test_RemoveAddressRevertWhen_ModuleIsNotIntialized() public {
        // it should revert
        vm.expectRevert();
        module.removeAddress(address(0), address(5));
    }

    function test_RemoveAddressWhenModuleIsIntialized() public {
        // it should remove the address from the whitelist
        test_OnInstallWhenModuleIsNotIntialized();

        address[] memory prevWhitelist = module.getWhitelist(address(this));

        module.removeAddress(address(1), _whitelist[1]);

        address[] memory whitelist = module.getWhitelist(address(this));
        assertEq(whitelist.length, prevWhitelist.length - 1);
    }

    function test_GetWhitelist() public {
        // it should return the whitelist
        test_OnInstallWhenModuleIsNotIntialized();

        address[] memory whitelist = module.getWhitelist(address(this));
        assertEq(whitelist.length, _whitelist.length);
    }

    function test_GetTokengatedTxHashShouldReturnTheTokengatedTxHash() public {
        // it should return the EIP-712 hash of the tokengatedTx
        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        tokengatedTx.flashLoanType = FlashLoanType.ERC721;
        tokengatedTx.nonce = 7;

        assertEq(module.getTokengatedTxHash(tokengatedTx), _expectedHash(tokengatedTx));
    }

    function test_OnFlashLoanRevertWhen_TheSenderIsNotAllowed() public {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        address borrower = address(1);
        Execution[] memory executions = new Execution[](1);
        executions[0] = Execution(address(1), 0, "");

        bytes memory data = abi.encode(FlashLoanType.ERC20, bytes("signature"), executions);

        bytes memory callData =
            abi.encodeCall(FlashloanCallback.onFlashLoan, (address(1), address(0), 0, 0, data));

        (bool success,) = address(module).call(abi.encodePacked(callData, address(2)));
        assertFalse(success);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureIsInvalid() public whenTheSenderIsAllowed {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        address borrower = address(1);
        Execution[] memory executions = new Execution[](1);
        executions[0] = Execution(address(1), 0, "");

        bytes memory data = abi.encode(FlashLoanType.ERC20, "", executions);

        bytes memory callData =
            abi.encodeCall(FlashloanCallback.onFlashLoan, (address(1), address(0), 0, 0, data));

        (bool success,) = address(module).call(abi.encodePacked(callData, address(this)));
        assertFalse(success);
    }

    function test_OnFlashLoanWhenTheSignatureIsValid() public whenTheSenderIsAllowed {
        // it should execute the flashloan
        // it should increment the nonce of the lender
        // it should return the right hash
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        _assertFlashLoanSucceeds(tokengatedTx, _signHash(_expectedHash(tokengatedTx)));

        assertEq(_executed.length, 2);
        assertEq(_executed[0], ExecutionLib.encodeBatch(tokengatedTx.executions));
        assertEq(module.nonce(address(this), tokengatedTx.lender), 1);
        assertEq(module.nonce(address(this), _whitelist[1]), 0);
        assertEq(module.nonce(address(this), tokengatedTx.borrower), 0);

        tokengatedTx.borrower = makeAddr("otherBorrower");
        tokengatedTx.nonce = 1;
        _assertFlashLoanSucceeds(tokengatedTx, _sign(tokengatedTx));
        assertEq(module.nonce(address(this), tokengatedTx.lender), 2);

        tokengatedTx.lender = _whitelist[1];
        tokengatedTx.nonce = 0;
        _assertFlashLoanSucceeds(tokengatedTx, _sign(tokengatedTx));
        assertEq(module.nonce(address(this), _whitelist[0]), 2);
        assertEq(module.nonce(address(this), _whitelist[1]), 1);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureWasAlreadyUsed()
        public
        whenTheSenderIsAllowed
    {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        bytes memory signature = _sign(tokengatedTx);

        _assertFlashLoanSucceeds(tokengatedTx, signature);
        _assertSignatureRejected(tokengatedTx, signature);

        tokengatedTx.borrower = makeAddr("otherBorrower");
        _assertSignatureRejected(tokengatedTx, signature);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureIsForAnotherBorrower()
        public
        whenTheSenderIsAllowed
    {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        bytes memory signature = _sign(tokengatedTx);

        tokengatedTx.borrower = makeAddr("otherBorrower");
        _assertSignatureRejected(tokengatedTx, signature);

        tokengatedTx.borrower = makeAddr("borrower");
        _assertFlashLoanSucceeds(tokengatedTx, signature);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureIsForAnotherLender()
        public
        whenTheSenderIsAllowed
    {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        bytes memory signature = _sign(tokengatedTx);

        tokengatedTx.lender = _whitelist[1];
        _assertSignatureRejected(tokengatedTx, signature);

        tokengatedTx.lender = _whitelist[0];
        _assertFlashLoanSucceeds(tokengatedTx, signature);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureIsForAnotherAccount()
        public
        whenTheSenderIsAllowed
    {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        bytes memory signature = _sign(tokengatedTx);

        address otherAccount = makeAddr("otherAccount");
        vm.etch(otherAccount, address(this).code);
        vm.prank(otherAccount);
        module.onInstall(abi.encode(_whitelist));

        tokengatedTx.account = otherAccount;
        _assertSignatureRejected(tokengatedTx, signature);

        tokengatedTx.account = address(this);
        _assertFlashLoanSucceeds(tokengatedTx, signature);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureIsForAnotherChainId()
        public
        whenTheSenderIsAllowed
    {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        bytes memory signature = _sign(tokengatedTx);

        uint256 chainId = block.chainid;
        vm.chainId(chainId + 1);
        _assertSignatureRejected(tokengatedTx, signature);

        vm.chainId(chainId);
        _assertFlashLoanSucceeds(tokengatedTx, signature);
    }

    function test_OnFlashLoanRevertWhen_TheSignatureIsForAnotherFee()
        public
        whenTheSenderIsAllowed
    {
        // it should revert
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        bytes memory signature = _sign(tokengatedTx);

        tokengatedTx.fee = 6;
        _assertSignatureRejected(tokengatedTx, signature);

        tokengatedTx.fee = 5;
        _assertFlashLoanSucceeds(tokengatedTx, signature);
    }

    function test_OnFlashLoanWhenTheTokenIsERC20() public whenTheSenderIsAllowed {
        // it should approve the lender for the amount and fee
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        _assertFlashLoanSucceeds(tokengatedTx, _sign(tokengatedTx));

        _assertApproval(tokengatedTx.token, tokengatedTx.lender, 105);
    }

    function test_OnFlashLoanWhenTheTokenIsERC721() public whenTheSenderIsAllowed {
        // it should approve the lender for the token id
        test_OnInstallWhenModuleIsNotIntialized();

        FlashloanCallback.TokengatedTx memory tokengatedTx = _tokengatedTx();
        tokengatedTx.flashLoanType = FlashLoanType.ERC721;
        _assertFlashLoanSucceeds(tokengatedTx, _sign(tokengatedTx));

        _assertApproval(tokengatedTx.token, tokengatedTx.lender, 100);
    }

    function test_NameShouldReturnFlashloanCallback() public {
        // it should return FlashloanCallback
        string memory name = module.name();
        assertEq(name, "FlashloanCallback");
    }

    function test_VersionShouldReturn100() public {
        // it should return 1.0.0
        string memory version = module.version();
        assertEq(version, "1.0.0");
    }

    function test_IsModuleTypeWhenTypeIDIs2And3() public {
        // it should return true
        bool isModuleType = module.isModuleType(2);
        assertTrue(isModuleType);

        isModuleType = module.isModuleType(3);
        assertTrue(isModuleType);
    }

    function test_IsModuleTypeWhenTypeIDIsNot2Or3() public {
        // it should return false
        bool isModuleType = module.isModuleType(1);
        assertFalse(isModuleType);
    }

    /*//////////////////////////////////////////////////////////////////////////
                                    MODIFIERS
    //////////////////////////////////////////////////////////////////////////*/

    modifier whenModuleIsIntialized() {
        _;
    }

    modifier whenTheSenderIsAllowed() {
        _;
    }

    /*//////////////////////////////////////////////////////////////////////////
                                      HELPERS
    //////////////////////////////////////////////////////////////////////////*/

    function _tokengatedTx()
        internal
        returns (FlashloanCallback.TokengatedTx memory tokengatedTx)
    {
        Execution[] memory executions = new Execution[](2);
        executions[0] = Execution(makeAddr("target"), 1, hex"1234");
        executions[1] = Execution(makeAddr("otherTarget"), 0, "");

        tokengatedTx = FlashloanCallback.TokengatedTx({
            account: address(this),
            lender: _whitelist[0],
            borrower: makeAddr("borrower"),
            flashLoanType: FlashLoanType.ERC20,
            token: makeAddr("token"),
            amount: 100,
            fee: 5,
            executions: executions,
            nonce: 0
        });
    }

    function _expectedHash(FlashloanCallback.TokengatedTx memory tokengatedTx)
        internal
        view
        returns (bytes32)
    {
        bytes32 executionTypehash =
            keccak256("Execution(address target,uint256 value,bytes callData)");
        bytes32 firstExecution = keccak256(
            abi.encode(
                executionTypehash,
                tokengatedTx.executions[0].target,
                tokengatedTx.executions[0].value,
                keccak256(tokengatedTx.executions[0].callData)
            )
        );
        bytes32 secondExecution = keccak256(
            abi.encode(
                executionTypehash,
                tokengatedTx.executions[1].target,
                tokengatedTx.executions[1].value,
                keccak256(tokengatedTx.executions[1].callData)
            )
        );

        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(
                    "TokengatedTx(address account,address lender,address borrower,uint8 flashLoanType,"
                    "address token,uint256 amount,uint256 fee,Execution[] executions,uint256 nonce)"
                    "Execution(address target,uint256 value,bytes callData)"
                ),
                tokengatedTx.account,
                tokengatedTx.lender,
                tokengatedTx.borrower,
                uint8(tokengatedTx.flashLoanType),
                tokengatedTx.token,
                tokengatedTx.amount,
                tokengatedTx.fee,
                keccak256(bytes.concat(firstExecution, secondExecution)),
                tokengatedTx.nonce
            )
        );
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("FlashloanCallback"),
                keccak256("1.0.0"),
                block.chainid,
                address(module)
            )
        );
        return keccak256(bytes.concat(hex"1901", domainSeparator, structHash));
    }

    function _sign(FlashloanCallback.TokengatedTx memory tokengatedTx)
        internal
        view
        returns (bytes memory)
    {
        return _signHash(module.getTokengatedTxHash(tokengatedTx));
    }

    function _signHash(bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_KEY, hash);
        return abi.encodePacked(r, s, v);
    }

    function _callOnFlashLoan(
        FlashloanCallback.TokengatedTx memory tokengatedTx,
        bytes memory signature
    )
        internal
        returns (bool success, bytes memory returnData)
    {
        bytes memory callData = abi.encodeCall(
            FlashloanCallback.onFlashLoan,
            (
                tokengatedTx.borrower,
                tokengatedTx.token,
                tokengatedTx.amount,
                tokengatedTx.fee,
                abi.encode(tokengatedTx.flashLoanType, signature, tokengatedTx.executions)
            )
        );

        vm.prank(tokengatedTx.account);
        return address(module).call(abi.encodePacked(callData, tokengatedTx.lender));
    }

    function _assertFlashLoanSucceeds(
        FlashloanCallback.TokengatedTx memory tokengatedTx,
        bytes memory signature
    )
        internal
    {
        (bool success, bytes memory returnData) = _callOnFlashLoan(tokengatedTx, signature);
        assertTrue(success);
        assertEq(abi.decode(returnData, (bytes32)), keccak256("ERC3156FlashBorrower.onFlashLoan"));
    }

    function _assertSignatureRejected(
        FlashloanCallback.TokengatedTx memory tokengatedTx,
        bytes memory signature
    )
        internal
    {
        (bool success, bytes memory returnData) = _callOnFlashLoan(tokengatedTx, signature);
        assertFalse(success);
        assertEq(returnData, abi.encodePacked(FlashloanCallback.TokenGatedTxFailed.selector));
    }

    function _assertApproval(address token, address spender, uint256 value) internal view {
        assertEq(
            _executed[_executed.length - 1],
            ExecutionLib.encodeSingle(token, 0, abi.encodeCall(IERC20.approve, (spender, value)))
        );
    }

    /*//////////////////////////////////////////////////////////////////////////
                                      CALLBACKS
    //////////////////////////////////////////////////////////////////////////*/

    function executeFromExecutor(
        bytes32 mode,
        bytes calldata executionCalldata
    )
        external
        payable
        returns (bytes[] memory returnData)
    {
        _executed.push(executionCalldata);
        returnData = new bytes[](1);
    }

    function isValidSignature(
        bytes32 _hash,
        bytes memory _signature
    )
        public
        view
        returns (bytes4 magicValue)
    {
        if (ECDSA.tryRecover(_hash, _signature) != vm.addr(SIGNER_KEY)) {
            return 0xffffffff;
        }
        return 0x1626ba7e;
    }
}
