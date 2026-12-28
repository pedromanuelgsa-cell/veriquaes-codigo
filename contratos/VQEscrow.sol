// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/*
 * VeriQuaes - Depósito en garantía (Mercado VQ)
 *
 * Un solo contrato guarda muchas compras. Cada compra tiene 3 personas:
 *   comprador (deposita), vendedor (cobra) y árbitro (solo decide si hay problema).
 *
 *   1. El comprador deposita USDT o VQ con fund(). El dinero queda en el contrato, no lo tiene nadie.
 *   2. Si todo sale bien, el comprador libera el pago al vendedor con release().
 *   3. Si el vendedor no puede cumplir, devuelve el dinero al comprador con refund().
 *   4. Si hay problema, cualquiera de los dos abre una disputa con dispute() antes del plazo,
 *      y el árbitro reparte el dinero con rule() (todo al vendedor, todo al comprador o una parte a cada uno).
 *   5. Si vence el plazo y el comprador no se quejó, el vendedor cobra con claim().
 *   6. Si el árbitro desaparece, 180 días después del plazo cualquiera de los dos puede cerrar la disputa
 *      con timeoutSplit(): mitad para cada uno. Así el dinero nunca queda trabado para siempre.
 *
 * Sin dueño, sin comisiones, sin pausa, sin actualizaciones: nadie (ni VeriQuaes) puede tocar el dinero
 * fuera de estas reglas. El árbitro nunca puede quedarse con el dinero: solo repartirlo entre comprador y vendedor.
 * Sin constructor ni variables inmutables: el código desplegado es siempre el mismo, así la página puede
 * comprobar (por el hash del código) que un contrato es exactamente este antes de usarlo.
 */

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

contract VQEscrow is ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    enum State { None, Funded, Disputed, Released, Refunded, Ruled }

    struct Deal {
        address buyer;
        uint64 deadline;
        State state;
        address seller;
        address arbiter;
        address token;
        uint256 amount;
    }

    uint256 public constant MAX_TIME = 365 days;
    uint256 public constant ARBITER_TIMEOUT = 180 days;

    mapping(bytes32 => Deal) public deals;

    event Funded(bytes32 indexed id, address indexed buyer, address indexed seller, address arbiter, address token, uint256 amount, uint64 deadline);
    event Disputed(bytes32 indexed id, address by);
    event Paid(bytes32 indexed id, State result, uint256 toSeller, uint256 toBuyer, address by);

    error Exists();
    error BadParams();
    error NotFound();
    error NotAllowed();
    error WrongState();
    error TooEarly();
    error TooLate();

    /// Id de una compra: depende del comprador y de una referencia elegida por él (por ejemplo el aviso).
    function dealId(address buyer, bytes32 ref) public pure returns (bytes32) {
        return keccak256(abi.encode(buyer, ref));
    }

    function fund(bytes32 ref, address seller, address arbiter, address token, uint256 amount, uint64 deadline)
        external nonReentrant returns (bytes32 id)
    {
        id = dealId(msg.sender, ref);
        if (deals[id].state != State.None) revert Exists();
        if (seller == address(0) || arbiter == address(0) || token == address(0) || token.code.length == 0) revert BadParams();
        if (seller == msg.sender || arbiter == msg.sender || arbiter == seller) revert BadParams();
        if (amount == 0 || deadline <= block.timestamp || deadline > block.timestamp + MAX_TIME) revert BadParams();
        uint256 got = _pull(token, amount);
        deals[id] = Deal(msg.sender, deadline, State.Funded, seller, arbiter, token, got);
        emit Funded(id, msg.sender, seller, arbiter, token, got, deadline);
    }

    /// Trae el dinero del comprador y devuelve lo que realmente llegó (por si el token cobra comisión al transferir).
    function _pull(address token, uint256 amount) private returns (uint256 got) {
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        got = IERC20(token).balanceOf(address(this)) - before;
        if (got == 0) revert BadParams();
    }

    function _get(bytes32 id) private view returns (Deal storage d) {
        d = deals[id];
        if (d.state == State.None) revert NotFound();
    }

    function _pay(bytes32 id, Deal storage d, State result, uint256 toSeller) private {
        uint256 toBuyer = d.amount - toSeller;
        d.state = result;
        if (toSeller > 0) IERC20(d.token).safeTransfer(d.seller, toSeller);
        if (toBuyer > 0) IERC20(d.token).safeTransfer(d.buyer, toBuyer);
        emit Paid(id, result, toSeller, toBuyer, msg.sender);
    }

    /// El comprador recibió lo que compró: el pago va al vendedor (también sirve en disputa).
    function release(bytes32 id) external nonReentrant {
        Deal storage d = _get(id);
        if (msg.sender != d.buyer) revert NotAllowed();
        if (d.state != State.Funded && d.state != State.Disputed) revert WrongState();
        _pay(id, d, State.Released, d.amount);
    }

    /// El vendedor devuelve todo al comprador (también sirve en disputa).
    function refund(bytes32 id) external nonReentrant {
        Deal storage d = _get(id);
        if (msg.sender != d.seller) revert NotAllowed();
        if (d.state != State.Funded && d.state != State.Disputed) revert WrongState();
        _pay(id, d, State.Refunded, 0);
    }

    /// Comprador o vendedor piden al árbitro que decida. Solo antes del plazo.
    function dispute(bytes32 id) external {
        Deal storage d = _get(id);
        if (msg.sender != d.buyer && msg.sender != d.seller) revert NotAllowed();
        if (d.state != State.Funded) revert WrongState();
        if (block.timestamp > d.deadline) revert TooLate();
        d.state = State.Disputed;
        emit Disputed(id, msg.sender);
    }

    /// Venció el plazo sin quejas: el vendedor cobra.
    function claim(bytes32 id) external nonReentrant {
        Deal storage d = _get(id);
        if (msg.sender != d.seller) revert NotAllowed();
        if (d.state != State.Funded) revert WrongState();
        if (block.timestamp <= d.deadline) revert TooEarly();
        _pay(id, d, State.Released, d.amount);
    }

    /// El árbitro reparte: sellerBps = parte para el vendedor en diez milésimos (10000 = todo al vendedor, 0 = todo al comprador).
    function rule(bytes32 id, uint16 sellerBps) external nonReentrant {
        Deal storage d = _get(id);
        if (msg.sender != d.arbiter) revert NotAllowed();
        if (d.state != State.Disputed) revert WrongState();
        if (sellerBps > 10000) revert BadParams();
        _pay(id, d, State.Ruled, d.amount * sellerBps / 10000);
    }

    /// El árbitro no apareció en 180 días después del plazo: mitad para cada uno.
    function timeoutSplit(bytes32 id) external nonReentrant {
        Deal storage d = _get(id);
        if (msg.sender != d.buyer && msg.sender != d.seller) revert NotAllowed();
        if (d.state != State.Disputed) revert WrongState();
        if (block.timestamp <= uint256(d.deadline) + ARBITER_TIMEOUT) revert TooEarly();
        _pay(id, d, State.Ruled, d.amount / 2);
    }
}
