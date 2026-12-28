// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/*
 * VeriQuaes (VQ)
 * - Supply máximo y fijo: 8.300.000.000 VQ (una por cada persona del mundo), creados UNA sola vez en este constructor.
 * - No existe función para crear más monedas: no hay mint, no hay dueño, no hay pausa, no hay lista negra.
 *   Nadie (ni el fundador) puede imprimir, congelar ni quitar monedas a nadie.
 * - El supply solo puede bajar: cualquiera puede quemar sus propias VQ (burn).
 * - El reparto queda escrito en el contrato y se puede verificar en el explorador:
 *     60% Comunidad  -> bóveda con "halving de reparto" (se libera a la mitad cada 4 años)
 *     15% Fundador   -> bloqueado 1 año y luego se libera en línea recta hasta los 4 años
 *     15% Ecosistema -> se libera en línea recta durante 4 años
 *     10% Liquidez   -> disponible desde el inicio para el mercado
 */

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {VestingWallet} from "@openzeppelin/contracts/finance/VestingWallet.sol";
import {VestingWalletCliff} from "@openzeppelin/contracts/finance/VestingWalletCliff.sol";

/// Bóveda del fundador: 1 año bloqueado, luego lineal hasta completar 4 años.
contract VQFounderVesting is VestingWalletCliff {
    constructor(address beneficiary, uint64 start_)
        VestingWallet(beneficiary, start_, 4 * 365 days)
        VestingWalletCliff(365 days)
    {}
}

/// Bóveda del ecosistema: lineal durante 4 años.
contract VQEcosystemVesting is VestingWallet {
    constructor(address beneficiary, uint64 start_) VestingWallet(beneficiary, start_, 4 * 365 days) {}
}

/// Bóveda de la comunidad con "halving de reparto".
/// Era 0 (años 0-4) libera el 50% del total, era 1 el 25%, era 2 el 12,5%... siempre en línea recta dentro de cada era.
/// Al terminar la era 9 (año 40) se libera el resto (menos del 0,1%).
contract VQCommunityVault is VestingWallet {
    uint64 public constant ERA = 4 * 365 days;
    uint256 public constant ERAS = 10;

    constructor(address beneficiary, uint64 start_) VestingWallet(beneficiary, start_, uint64(ERA * ERAS)) {}

    function _vestingSchedule(uint256 total, uint64 timestamp) internal view override returns (uint256) {
        if (timestamp < start()) return 0;
        uint256 elapsed = timestamp - start();
        uint256 k = elapsed / ERA;
        if (k >= ERAS) return total;
        // liberado al inicio de la era k = total * (1 - 1/2^k)
        uint256 base = total - (total >> k);
        // la era k libera total / 2^(k+1), en línea recta
        uint256 eraAmount = total >> (k + 1);
        return base + (eraAmount * (elapsed % ERA)) / ERA;
    }
}

contract VQToken is ERC20, ERC20Burnable, ERC20Permit {
    uint256 public constant MAX_SUPPLY = 8_300_000_000 ether; // 8.300 millones: una por cada persona del planeta (ONU, 2026)

    address public immutable communityVault;
    address public immutable founderVesting;
    address public immutable ecosystemVesting;
    address public immutable liquidityWallet;

    constructor(address community, address founder, address ecosystem, address liquidity)
        ERC20("VeriQuaes", "VQ")
        ERC20Permit("VeriQuaes")
    {
        require(community != address(0) && founder != address(0) && ecosystem != address(0) && liquidity != address(0), "VQ: direccion vacia");
        uint64 t0 = uint64(block.timestamp);

        communityVault = address(new VQCommunityVault(community, t0));
        founderVesting = address(new VQFounderVesting(founder, t0));
        ecosystemVesting = address(new VQEcosystemVesting(ecosystem, t0));
        liquidityWallet = liquidity;

        _mint(communityVault, (MAX_SUPPLY * 60) / 100);
        _mint(founderVesting, (MAX_SUPPLY * 15) / 100);
        _mint(ecosystemVesting, (MAX_SUPPLY * 15) / 100);
        _mint(liquidity, (MAX_SUPPLY * 10) / 100);

        assert(totalSupply() == MAX_SUPPLY);
    }
}
