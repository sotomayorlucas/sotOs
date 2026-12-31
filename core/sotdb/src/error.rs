// SPDX-License-Identifier: MIT
//! Los errores de sotDB son valores: cada operación devuelve `Result` y el
//! llamador decide al lado de la llamada. Ninguno se imprime ni se esconde.

/// Por qué se rechazó algo leído del disco. Sirve para diagnosticar y para
/// contar; el llamador no debería tratar las variantes de forma distinta:
/// las tres significan "esto no es lo que se escribió".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Corruption {
    /// El contenido no coincide con el hash que guardaba quien lo apunta.
    Hash,
    /// El hash coincide (o no aplica) pero los bytes no respetan el formato.
    Structure,
    /// Un número de página cae fuera del rango que declara el superbloque.
    Range,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// El dispositivo de bloques devolvió un error.
    Io,
    /// Lo leído no es lo que se escribió. Nunca se devuelve un dato dudoso.
    Corrupt(Corruption),
    /// Ninguno de los dos superbloques es válido.
    NoSuperblock,
    /// El superbloque es válido pero de otro formato (versión, hash, tamaños).
    Unsupported,
    /// La clave supera `KEY_MAX`.
    KeyTooLong,
    /// El valor supera `VAL_MAX`.
    ValueTooLong,
    /// El buffer de salida del llamador no alcanza para la clave o el valor.
    BufferTooSmall,
    /// No quedan páginas: ni reciclables ni sin estrenar.
    Full,
    /// El árbol necesitaría más de `MAX_HEIGHT` niveles.
    TreeTooDeep,
    /// Ya hay una transacción de escritura abierta (hay un solo escritor).
    TxnActive,
    /// La operación necesita una transacción abierta.
    NoTxn,
    /// Una operación anterior de esta transacción falló a medio camino; solo
    /// se la puede abortar.
    TxnPoisoned,
    /// No quedan lugares en la tabla de snapshots fijados.
    TooManySnapshots,
    /// El commit falló después de empezar a escribir el superbloque: en disco
    /// quedó la generación nueva o la anterior y este manejador ya no sabe
    /// cuál. Hay que descartarlo y volver a abrir.
    NeedsReopen,
    /// Se rompió una invariante interna. Es un defecto de sotDB, no del disco.
    Internal,
    /// Parámetro inválido (por ejemplo, un dispositivo de menos de 3 páginas).
    Invalid,
}

pub type Result<T> = core::result::Result<T, Error>;

pub(crate) const CORRUPT_STRUCTURE: Error = Error::Corrupt(Corruption::Structure);
pub(crate) const CORRUPT_RANGE: Error = Error::Corrupt(Corruption::Range);
pub(crate) const CORRUPT_HASH: Error = Error::Corrupt(Corruption::Hash);
