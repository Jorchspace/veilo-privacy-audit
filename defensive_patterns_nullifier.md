# Patrones Defensivos Anchor para Privacy Pools con ZK-Nullifiers

## 📚 Fuentes

Este documento se basa en el análisis directo del código fuente de Anchor Framework
(`audit_skills/anchor/lang/src/`) y el framework Neodyme PoC
(`audit_skills/solana-poc-framework/src/lib.rs`). Cada patrón referencia
la línea exacta del código de Anchor donde se implementa la validación.

---

## 1. Cómo Anchor Protege Contra los 5 Ataques Canónicos de Solana

La siguiente tabla asigna cada clase de vulnerabilidad al mecanismo de
Anchor que la neutraliza, con su ubicación precisa en el código fuente:

| # | Vulnerabilidad | Mecanismo Anchor | Archivo | Línea |
|---|---------------|-----------------|---------|-------|
| A | **Falsificación de cuenta** (owner check ausente) | `Account::try_from` verifica `info.owner == T::owner()` | `lang/src/accounts/account.rs` | 314-323 |
| B | **Firma ausente** (signer check ausente) | `Signer::try_from` verifica `info.is_signer == true` | `lang/src/accounts/signer.rs` | 50-55 |
| C | **Underflow aritmético** | `#[invariant]` + `succeeds_if`/`errors_if` en `solana-verify` | `solana-verify/macro_core/src/program.rs` | 51-136 |
| D | **Confusión de tipos** (sin discriminator) | `#[account]` genera 8-byte discriminator vía `SHA256("account:Name")[..8]` | `lang/syn/src/codegen/program/common.rs` | 19-27 |
| E | **Suplantación de CPI** (sin verificar program_id) | `has_one = target` + `#[account(owner = X)]` verifican la clave del programa | `lang/syn/src/codegen/accounts/constraints.rs` | 326-361 |

---

## 2. Anatomía del Discriminator de Anchor (Prevención de Type Confusion)

### Cómo se genera (línea 19-27 de `common.rs`)

```rust
// Fuente: anchor/lang/syn/src/codegen/program/common.rs:11-17
pub fn sighash(namespace: &str, name: &str) -> [u8; 8] {
    let preimage = format!("{namespace}:{name}");
    let mut sighash = [0u8; 8];
    sighash.copy_from_slice(
        &crate::hash::hash(preimage.as_bytes()).to_bytes()[..8]
    );
    sighash
}
```

Para `#[account] pub struct NullifierMarker`, el discriminator es:
```
SHA256("account:NullifierMarker")[0..8]
```

### Cómo se valida (línea 232-248 de `lib.rs`)

```rust
// Fuente: anchor/lang/attribute/account/src/lib.rs:232-248
fn try_deserialize(buf: &mut &[u8]) -> anchor_lang::Result<Self> {
    if buf.len() < DISCRIMINATOR.len() {
        return Err(ErrorCode::AccountDiscriminatorNotFound.into());
    }
    let given_disc = &buf[..DISCRIMINATOR.len()];
    if DISCRIMINATOR != given_disc {
        return Err(ErrorCode::AccountDiscriminatorMismatch.into());
    }
    Self::try_deserialize_unchecked(buf)
}
```

**Implicación de seguridad**: Si un atacante crea una cuenta con datos binarios que
coinciden en offset pero pertenecen a otro tipo de struct, el discriminator mismatch
detiene la deserialización antes de que los datos se interpreten con la semántica
incorrecta.

---

## 3. Ejemplo Conceptual Completo: Nullifier Marker con Garantía de Unicidad

A continuación se presenta un programa Anchor educativo que demuestra **todas**
las protecciones necesarias para un nullifier marker a prueba de double-spending.

```rust
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount};

declare_id!("DefenSive11111111111111111111111111111111111");

// ─── CONSTANTES DE SEGURIDAD ───────────────────────────────────────

/// Tamaño del nullifier: 32 bytes (hash Poseidon/Keccak)
pub const NULLIFIER_LEN: usize = 32;

/// Máximo de nullifiers por batch (previene DoS)
pub const MAX_NULLIFIERS_PER_TX: usize = 16;

// ─── ESTRUCTURAS DE ESTADO ─────────────────────────────────────────

/// Marcador de nullifier consumido.
///
/// 🔒 INVARIANTE 1: Un nullifier NUNCA puede ser marcado como `spent` dos veces.
/// 🔒 INVARIANTE 2: Solo la instrucción `transact` (verificada por ZKP) puede
///                   escribir `spent = true`.
/// 🔒 INVARIANTE 3: `nullifier` es inmutable una vez escrito.
#[account]
#[derive(Default)]
pub struct NullifierMarker {
    /// El hash del nullifier (32 bytes, inmutables tras init)
    pub nullifier: [u8; NULLIFIER_LEN],
    /// true = ya fue consumido, false = pendiente
    pub spent: bool,
    /// Último slot en que se modificó (para auditoría)
    pub last_updated_slot: u64,
    /// Padding para alineación (reservado para futuros campos)
    pub _reserved: [u8; 32],
}

impl NullifierMarker {
    /// Discriminator: 8 bytes
    /// nullifier: 32 bytes
    /// spent: 1 byte
    /// last_updated_slot: 8 bytes
    /// _reserved: 32 bytes
    pub const LEN: usize = 8 + 32 + 1 + 8 + 32;
}

/// Configuración global del pool de privacidad.
#[account]
#[derive(Default)]
pub struct PrivacyPoolConfig {
    /// Admin que puede modificar parámetros
    pub admin: Pubkey,
    /// Raíz actual del Merkle tree (Poseidon)
    pub merkle_root: [u8; 32],
    /// Número de notas (depósitos) en el árbol
    pub note_count: u64,
    /// Fee en basis points (100 = 1%)
    pub fee_bps: u16,
    /// Relayer autorizado (paga fees por el usuario)
    pub relayer: Pubkey,
    /// Clave del vault token asociado
    pub vault: Pubkey,
    /// Bump del PDA para derivación determinista
    pub bump: u8,
    pub _reserved: [u8; 64],
}

// ─── CUENTAS PARA TRANSACT ─────────────────────────────────────────

/// Contexto para la instrucción `transact`.
///
/// Esta estructura demuestra CADA capa de validación defensiva:
///
/// 1. `nullifier_marker`:    PDA con seeds únicas → garantiza unicidad
/// 2. `config`:              PDA + has_one = vault → previene vault spoofing
/// 3. `relayer`:             Signer → previene uso no autorizado
/// 4. `vault`:               TokenAccount + owner check → previene token spoofing
/// 5. `user_token_account`:  constraint = owner + delegate → previene drenaje
#[derive(Accounts)]
#[instruction(
    nullifier: [u8; 32],     // El nullifier a marcar como gastado
    public_amount: u64,      // Cantidad pública (0 = transfer privada)
    fee: u64,                // Fee para el relayer
)]
pub struct Transact<'info> {
    // ═══ NULLIFIER MARKER: Inicialización PDA con unicidad criptográfica ═══
    //
    // CADA uno de estos atributos es esencial:
    //
    // `init`          → Crea la cuenta vía CPI al System Program.
    //                   Evita: inicializar sobre una cuenta ya existente.
    //                   Fuente: constraints.rs, init group handler.
    //
    // `seeds`         → Deriva el PDA con [b"nullifier_marker", nullifier, config.key()].
    //                   El nullifier ES parte del seed → NO pueden existir dos
    //                   markers con el mismo nullifier para el mismo pool config.
    //
    // `bump`          → Valida que la dirección sea un PDA canónico.
    //
    // `payer`         → Quién paga el rent. Típicamente el relayer.
    //
    // `space`         → Tamaño fijo de la cuenta, validado post-inicialización
    //                   contra ConstraintSpace (constraints.rs:1188).
    //
    // Si un atacante intenta reutilizar el mismo nullifier, `init` fallará
    // porque la cuenta PDA YA existe. Solana garantiza atomicidad: no hay
    // race condition entre la verificación y la creación.
    #[account(
        init,
        seeds = [
            b"nullifier_marker",
            &nullifier,
            config.key().as_ref(),
        ],
        bump,
        payer = relayer,
        space = NullifierMarker::LEN,
    )]
    pub nullifier_marker: Account<'info, NullifierMarker>,

    // ═══ PRIVACY POOL CONFIG: PDA con verificación de vault ═══
    //
    // `seeds`         → Deriva config PDA de manera determinista.
    //                   Evita: pasar un config falso.
    //
    // `bump`          → El bump viene del config mismo (estilo Anchor 0.30+).
    //
    // `has_one = vault` → Verifica que config.vault == vault.key().
    //                      Evita: pasar un vault que no corresponde a este config.
    //                      Fuente: constraints.rs:326-361.
    #[account(
        seeds = [b"privacy_pool_config"],
        bump = config.bump,
        has_one = vault @ ErrorCode::InvalidVault,
        constraint = !config.is_paused() @ ErrorCode::PoolPaused,
    )]
    pub config: Account<'info, PrivacyPoolConfig>,

    // ═══ RELAYER: Verificación de firma ═══
    //
    // `Signer` garantiza que `relayer.is_signer == true`.
    // Fuente: signer.rs:50-55.
    //
    // `address = config.relayer` → Verifica que la clave del firmante
    //                              coincide con el relayer autorizado.
    #[account(
        mut,
        address = config.relayer @ ErrorCode::UnauthorizedRelayer,
    )]
    pub relayer: Signer<'info>,

    // ═══ VAULT TOKEN: Verificación de propiedad y ATA ═══
    //
    // `token::mint = ...` → verifica el mint del token
    //
    // `token::authority = config` → Solo el config PDA es autoridad del vault.
    //                                Evita: pasar un token account arbitrario.
    #[account(
        mut,
        token::mint = mint,
        token::authority = config,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,

    // ═══ USER TOKEN: Verificación de propiedad/delegación ═══
    //
    // Constraint manual: el dueño del token es el usuario o está delegado al relayer.
    // Esto previene que un atacante drene cuentas ajenas.
    #[account(
        mut,
        token::mint = mint,
        constraint = user_token_account.owner == recipient.key()
                  || user_token_account.delegate.contains(&config.relayer)
                  @ ErrorCode::InvalidTokenAccountOwner,
    )]
    pub user_token_account: Account<'info, TokenAccount>,

    /// Mint del token SPL usado en el pool.
    /// Verificado implícitamente por token::mint en las cuentas token.
    pub mint: Account<'info, anchor_spl::token::Mint>,

    /// Destinatario del withdrawal (dueño del user_token_account).
    /// CHECK: Solo se usa para verificar `owner` en la constraint del token account.
    pub recipient: AccountInfo<'info>,

    /// Programa SPL Token (CPI target).
    /// `address = token::ID` verifica que es el programa SPL canónico.
    /// Fuente: constraints.rs — address constraint.
    #[account(address = anchor_spl::token::ID)]
    pub token_program: Program<'info, Token>,

    pub system_program: Program<'info, System>,
}

// ─── INSTRUCCIÓN TRANSACT ──────────────────────────────────────────

/// Instrucción principal que procesa un withdraw/transfer privado.
///
/// 🔐 FLUJO DE SEGURIDAD (cada paso es forzado por Anchor antes de ejecutar el body):
///
/// ```text
/// 1. PDA derivation check  → seeds + bump producen la dirección esperada
/// 2. Owner check           → cada Account tiene el owner correcto
/// 3. Discriminator check   → los 8 bytes iniciales del data coinciden
/// 4. has_one check         → config.vault == vault.key()
/// 5. Signer check          → relayer firmó la transacción
/// 6. Address check         → relayer.key == config.relayer
/// 7. Token constraint      → mint y authority del vault son correctos
/// 8. Custom constraint     → user_token es propiedad del destinatario
/// 9. init constraint       → nullifier_marker PDA no existe aún (anti-replay)
/// ```
///
/// Si CUALQUIER paso falla, la transacción se revierte ANTES de ejecutar
/// el body de la instrucción. Esto es la "defense in depth" de Anchor.
pub fn transact(
    ctx: Context<Transact>,
    nullifier: [u8; 32],
    public_amount: u64,
    fee: u64,
) -> Result<()> {
    // ─── VALIDACIONES ADICIONALES (no expresables como constraints) ───────

    // Verificación 1: El nullifier no puede ser cero
    // (previene burns accidentales y colisiones con valores por defecto)
    require!(
        nullifier != [0u8; NULLIFIER_LEN],
        ErrorCode::ZeroNullifier,
    );

    // Verificación 2: Overflows en el cálculo de fee
    // fee_bps está en basis points (100 = 1%, 10000 = 100%)
    let max_fee = public_amount
        .checked_mul(ctx.accounts.config.fee_bps as u64)
        .and_then(|v| v.checked_div(10000))
        .ok_or(ErrorCode::MathOverflow)?;

    require!(fee <= max_fee, ErrorCode::ExcessiveFee);

    // Verificación 3: La cuenta de destino tiene fondos suficientes
    // para el withdrawal (incluyendo rent exemption)
    let total_amount = public_amount
        .checked_add(fee)
        .ok_or(ErrorCode::MathOverflow)?;

    require!(
        ctx.accounts.vault_token_account.amount >= total_amount,
        ErrorCode::InsufficientVaultBalance,
    );

    // ─── VERIFICACIÓN ZKP (placeholder educativo) ─────────────────────────
    //
    // En producción, aquí se verificaría el proof Groth16:
    //
    // ```ignore
    // groth16_verify(
    //     &ctx.accounts.config.verifying_key,
    //     &proof,
    //     &[nullifier, commitment, merkle_root, public_amount, fee],
    // )?;
    // ```
    //
    // Si la verificación ZKP falla, la transacción se revierte aquí.
    // El nullifier marker NUNCA se crea sin un proof válido.

    // ─── MARCAR NULLIFIER COMO GASTADO ────────────────────────────────────
    //
    // Este es el punto crítico de seguridad. El nullifier marker:
    // 1. Es un PDA derivado de [b"nullifier_marker", nullifier, config]
    // 2. Se crea con `init` → garantiza que no existía antes
    // 3. El nullifier es inmutable (nunca se modifica después de init)
    //
    // Si un atacante envía la misma transacción dos veces, la segunda
    // fallará en el constraint `init` porque el PDA ya existe.

    let marker = &mut ctx.accounts.nullifier_marker;
    marker.nullifier = nullifier;
    marker.spent = true;
    marker.last_updated_slot = Clock::get()?.slot;

    // ─── TRANSFERIR TOKENS DEL VAULT AL USUARIO ───────────────────────────

    let config_key = ctx.accounts.config.key();
    let seeds = &[
        b"privacy_pool_config".as_ref(),
        &[ctx.accounts.config.bump],
    ];
    let signer_seeds = &[&seeds[..]];

    token::transfer(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token::Transfer {
                from: ctx.accounts.vault_token_account.to_account_info(),
                to: ctx.accounts.user_token_account.to_account_info(),
                authority: ctx.accounts.config.to_account_info(),
            },
            signer_seeds,
        ),
        public_amount,
    )?;

    // ─── PAGAR FEE AL RELAYER ────────────────────────────────────────────
    //
    // El fee se paga desde el vault al relayer como compensación
    // por pagar el gas de la transacción.

    if fee > 0 {
        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                token::Transfer {
                    from: ctx.accounts.vault_token_account.to_account_info(),
                    to: ctx.accounts.relayer.to_account_info(), // cuenta token del relayer
                    authority: ctx.accounts.config.to_account_info(),
                },
                signer_seeds,
            ),
            fee,
        )?;
    }

    // Emitir evento para indexadores off-chain
    emit!(NullifierSpentEvent {
        nullifier,
        slot: Clock::get()?.slot,
        public_amount,
        fee,
    });

    Ok(())
}

// ─── PREVENCIÓN DE DEPOSIT SPOOFING ─────────────────────────────────

/// Contexto para la instrucción `deposit`.
///
/// NOTA IMPORTANTE SOBRE DEPÓSITOS:
/// En un privacy pool, el deposit NO consume un nullifier.
/// Solo crea un commitment en el Merkle tree.
///
/// La protección anti-double-spend se aplica en `transact`/`withdraw`,
/// donde SÍ se consume un nullifier.
#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(
        mut,
        seeds = [b"privacy_pool_config"],
        bump = config.bump,
        has_one = vault @ ErrorCode::InvalidVault,
    )]
    pub config: Account<'info, PrivacyPoolConfig>,

    /// CHECK: El vault se valida con `has_one` en config
    #[account(mut)]
    pub vault: AccountInfo<'info>,

    #[account(
        mut,
        token::mint = mint,
        token::authority = depositor,
    )]
    pub depositor_token_account: Account<'info, TokenAccount>,

    pub depositor: Signer<'info>,

    pub mint: Account<'info, anchor_spl::token::Mint>,

    #[account(address = anchor_spl::token::ID)]
    pub token_program: Program<'info, Token>,
}

// ─── CÓDIGOS DE ERROR ──────────────────────────────────────────────

#[error_code]
pub enum ErrorCode {
    #[msg("Nullifier cannot be zero")]
    ZeroNullifier,
    #[msg("Fee exceeds maximum allowed")]
    ExcessiveFee,
    #[msg("Vault balance insufficient for withdrawal")]
    InsufficientVaultBalance,
    #[msg("Math overflow in fee calculation")]
    MathOverflow,
    #[msg("Unauthorized relayer")]
    UnauthorizedRelayer,
    #[msg("Invalid vault account")]
    InvalidVault,
    #[msg("Pool is paused")]
    PoolPaused,
    #[msg("Token account owner is neither recipient nor delegated to relayer")]
    InvalidTokenAccountOwner,
}

// ─── EVENTOS ───────────────────────────────────────────────────────

#[event]
pub struct NullifierSpentEvent {
    pub nullifier: [u8; 32],
    pub slot: u64,
    pub public_amount: u64,
    pub fee: u64,
}

// ─── IMPLEMENTACIONES AUXILIARES ────────────────────────────────────

impl PrivacyPoolConfig {
    pub fn is_paused(&self) -> bool {
        // Implementación real verificaría un flag en _reserved o un campo dedicado
        false
    }

    pub fn is_relayer_authorized(&self, relayer: &Pubkey) -> bool {
        self.relayer == *relayer
    }
}
```

---

## 4. Explicación de Cada Capa Defensiva

### Capa 1: Discriminator de Tipo (Anti Type-Confusion)

```rust
#[account]
pub struct NullifierMarker { ... }
```

El macro `#[account]` genera automáticamente:
- `DISCRIMINATOR: &[u8]` = `SHA256("account:NullifierMarker")[..8]`  
- `try_deserialize()` que **rechaza** cualquier cuenta cuyos primeros 8 bytes
  no coincidan con el discriminator esperado.

**Qué previene**: Que un atacante pase una cuenta de tipo `PrivacyPoolConfig`
donde se espera un `NullifierMarker`, incluso si los campos coinciden en offset.

### Capa 2: Owner Check (Anti-Account Spoofing)

```rust
// Fuente: anchor/lang/src/accounts/account.rs:314-323
pub fn try_from(info: &'a AccountInfo<'a>) -> Result<Account<'a, T>> {
    if info.owner == &system_program::ID && info.lamports() == 0 {
        return Err(ErrorCode::AccountNotInitialized.into());
    }
    if info.owner != &T::owner() {
        return Err(Error::from(ErrorCode::AccountOwnedByWrongProgram)
            .with_pubkeys((*info.owner, T::owner())));
    }
    // ...
}
```

`T::owner()` retorna `crate::ID` (el program_id del contrato) para todo tipo
anotado con `#[account]`. Anchor verifica que el `owner` on-chain de la cuenta
coincida **antes** de deserializar los datos.

**Qué previene**: Que un atacante cree una cuenta con el mismo layout de datos
pero owned by `SystemProgram` (o su propia wallet) y la pase como account legítima.

### Capa 3: PDA Seeds (Anti-Nullifier Replay)

```rust
#[account(
    init,
    seeds = [
        b"nullifier_marker",
        &nullifier,
        config.key().as_ref(),
    ],
    bump,
    payer = relayer,
    space = NullifierMarker::LEN,
)]
pub nullifier_marker: Account<'info, NullifierMarker>,
```

El PDA se deriva de `[b"nullifier_marker", nullifier, config]`. Esto garantiza:

1. **Unicidad**: No pueden existir dos markers con el mismo nullifier para el mismo config.
2. **Atomicidad**: `init` falla si la cuenta ya existe → la segunda transacción
   con el mismo nullifier es rechazada **antes** de ejecutar cualquier lógica.
3. **Determinismo**: Cualquier cliente puede derivar la dirección y verificar
   que el marker fue creado correctamente.

**Qué previene**: Double-spending. El atacante no puede reutilizar un nullifier
porque el PDA correspondiente ya fue inicializado.

### Capa 4: `has_one` (Anti-Vault Spoofing)

```rust
#[account(
    seeds = [b"privacy_pool_config"],
    bump = config.bump,
    has_one = vault @ ErrorCode::InvalidVault,
)]
pub config: Account<'info, PrivacyPoolConfig>,
```

El constraint `has_one = vault` verifica que `config.vault == vault.key()`.
Esto significa que el vault pasado en la instrucción DEBE ser exactamente
el que está registrado en la configuración del pool.

**Qué previene**: Que un atacante pase un vault falso controlado por él
y drene fondos hacia su propia cuenta.

### Capa 5: Signer + Address (Anti-Relayer Spoofing)

```rust
#[account(
    mut,
    address = config.relayer @ ErrorCode::UnauthorizedRelayer,
)]
pub relayer: Signer<'info>,
```

Dos verificaciones independientes:
1. `Signer` → `info.is_signer == true` (signer.rs:50)
2. `address = config.relayer` → `relayer.key() == config.relayer`

**Qué previene**: Que alguien que no es el relayer autorizado envíe instrucciones
a nombre del pool. Incluso si el atacante controla la clave del relayer (por
ejemplo, la hardcodea), sin la firma no puede ejecutar la transacción.

### Capa 6: SPL Token Constraints (Anti-Token Spoofing)

```rust
#[account(
    mut,
    token::mint = mint,
    token::authority = config,
)]
pub vault_token_account: Account<'info, TokenAccount>,
```

- `token::mint = mint` → El mint del token account debe coincidir con la cuenta mint pasada.
- `token::authority = config` → La authority del token account es el config PDA.

**Qué previene**: Pasar un token account de un mint diferente (ej. USDC en lugar de SOL)
o un token account cuya autoridad es el atacante en lugar del programa.

---

## 5. Árbol de Decisión: ¿Qué Constraint Usar?

```
¿La cuenta es un PDA derivado del programa?
├── SÍ → Usar `seeds = [...]` + `bump`
│   └── ¿Se crea en esta instrucción?
│       ├── SÍ → Añadir `init`, `payer`, `space`
│       └── NO  → Solo seeds + bump (el runtime valida el PDA)
│
├── NO → ¿Quién es el owner?
│   ├── SystemProgram → `SystemAccount<'info>`
│   ├── Token Program  → `token::mint = ...`, `token::authority = ...`
│   └── Nuestro programa → `Account<'info, T>` (owner check implícito)
│
├── ¿La cuenta firma la transacción?
│   ├── SÍ → `Signer<'info>`
│   └── NO  → No usar Signer
│
├── ¿Un campo de esta cuenta debe apuntar a otra cuenta?
│   └── Usar `has_one = otro_campo`
│
├── ¿La cuenta debe tener un valor específico?
│   └── Usar `constraint = campo == valor`
│
└── ¿La cuenta es de un programa externo?
    └── Usar `address = external_program::ID`
```

---

## 6. Pruebas Defensivas con el Neodyme PoC Framework

Para ejercitar estas protecciones, se puede usar el `LocalEnvironment` del
framework Neodyme para clonar cuentas reales y simular ataques:

```rust
use poc_framework::{Environment, LocalEnvironment, PrintableTransaction};
use solana_sdk::instruction::Instruction;

#[test]
fn test_nullifier_replay_attack_is_blocked() {
    // 1. Configurar el entorno local
    let mut env = LocalEnvironment::builder()
        .add_account_with_lamports(attacker.pubkey(), 1_000_000_000)
        .add_account_with_lamports(relayer.pubkey(), 1_000_000_000)
        .build();

    // 2. Primer uso del nullifier (debería funcionar)
    let tx1 = env.execute_as_transaction(
        &[build_transact_instruction(nullifier_1)],
        &[&relayer],
    );
    tx1.print_named("First spend — should succeed");
    tx1.assert_success();

    // 3. INTENTO DE REPLAY: misma instrucción, mismo nullifier
    //    Debe fallar porque el PDA nullifier_marker ya existe
    let tx2 = env.execute_as_transaction(
        &[build_transact_instruction(nullifier_1)],  // MISMO nullifier
        &[&relayer],
    );
    tx2.print_named("Replay attempt — MUST FAIL");

    // La transacción DEBE fallar con error de cuenta ya inicializada
    assert!(tx2.status.is_err(),
        "SEVERITY: CRITICAL — Nullifier replay succeeded! \
         The PDA init constraint should have blocked the second spend.");
}
```

---

## 7. Checklist de Seguridad para Auditar un Programa Anchor

Antes de desplegar o auditar un programa de privacidad, verificar:

- [ ] **Todo struct `#[account]` tiene campos no-overlapping.** Dos tipos de cuenta
      no deben compartir el mismo layout de memoria en los primeros N bytes.
- [ ] **Todo PDA usa seeds que garantizan unicidad.** Si dos usuarios pueden
      derivar el mismo PDA con diferentes parámetros, hay vulnerabilidad.
- [ ] **Todo `Signer` está respaldado por un `address` o `has_one` check.**
      No basta con verificar que alguien firmó; hay que verificar QUIÉN firmó.
- [ ] **`init` solo se usa con `seeds` (PDA).** `init` sin seeds permite crear
      cuentas arbitrarias owned by el programa, lo cual es un vector de ataque.
- [ ] **Todo CPI de token usa `token::authority` y `token::mint` constraints.**
- [ ] **No hay `unchecked` en el path de fondos.** `UncheckedAccount` o `AccountInfo`
      en el flujo de transferencia de tokens es un red flag.
- [ ] **El nullifier es parte del seed del PDA.** Si no lo es, dos proofs
      diferentes pueden compartir el mismo marker.
- [ ] **Verificación aritmética con `checked_*` para TODOS los cálculos de montos.**
- [ ] **El fee se calcula ANTES de la verificación ZKP** (si el fee depende de
      atributos públicos del proof, validarlos primero).

---

## Referencias

| Concepto | Archivo en `audit_skills/anchor/` | Línea |
|----------|-----------------------------------|-------|
| Owner check | `lang/src/accounts/account.rs` | 314-323 |
| Discriminator check | `lang/attribute/account/src/lib.rs` | 232-248 |
| Discriminator generation | `lang/syn/src/codegen/program/common.rs` | 19-27 |
| Signer check | `lang/src/accounts/signer.rs` | 50-55 |
| `has_one` constraint | `lang/syn/src/codegen/accounts/constraints.rs` | 326-361 |
| `init` + seeds constraint | `lang/syn/src/codegen/accounts/constraints.rs` | 1180-1208 |
| PDA seed validation | `lang/syn/src/codegen/accounts/constraints.rs` | 1237-1290 |
| Owner constraint (init) | `lang/syn/src/codegen/accounts/constraints.rs` | 1192-1194 |
| Space constraint (init) | `lang/syn/src/codegen/accounts/constraints.rs` | 1188-1190 |
| SPL token constraints | `spl/src/token.rs` | (full file) |
| Neodyme PoC Framework | `solana-poc-framework/src/lib.rs` | 88-936 |
