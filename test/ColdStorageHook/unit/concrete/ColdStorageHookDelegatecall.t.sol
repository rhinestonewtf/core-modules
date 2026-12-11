// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import { BaseTest } from "test/Base.t.sol";
import { ColdStorageHook } from "src/ColdStorageHook/ColdStorageHook.sol";
import { IERC7579Account } from "modulekit/accounts/common/interfaces/IERC7579Account.sol";
import {
    ModeLib,
    ModeCode,
    CALLTYPE_DELEGATECALL,
    EXECTYPE_DEFAULT,
    MODE_DEFAULT,
    ModePayload
} from "modulekit/accounts/common/lib/ModeLib.sol";

contract ColdStorageHookDelegatecallTest is BaseTest {
    ColdStorageHook internal hook;

    function setUp() public virtual override {
        BaseTest.setUp();
        hook = new ColdStorageHook();
        hook.onInstall(abi.encodePacked(uint128(1 days), address(0xbeef)));
    }

    function _delegatecall() internal pure returns (ModeCode, bytes memory) {
        return (
            ModeLib.encode(
                CALLTYPE_DELEGATECALL, EXECTYPE_DEFAULT, MODE_DEFAULT, ModePayload.wrap(0x00)
            ),
            abi.encodePacked(address(1), "")
        );
    }

    function test_PreCheckRevertWhen_ExecuteIsDelegatecall() public {
        (ModeCode mode, bytes memory executionCalldata) = _delegatecall();
        bytes memory msgData = abi.encodeCall(IERC7579Account.execute, (mode, executionCalldata));

        vm.expectRevert(ColdStorageHook.UnsupportedExecution.selector);
        hook.preCheck(address(this), 0, msgData);
    }

    function test_PreCheckRevertWhen_ExecuteFromExecutorIsDelegatecall() public {
        (ModeCode mode, bytes memory executionCalldata) = _delegatecall();
        bytes memory msgData =
            abi.encodeCall(IERC7579Account.executeFromExecutor, (mode, executionCalldata));

        vm.expectRevert(ColdStorageHook.UnsupportedExecution.selector);
        hook.preCheck(address(this), 0, msgData);
    }
}
