package namespace.stedd.mifare.desfire;

/**
 * Перечисление методов шифрования данных у карт Mifare DES Fire.
 * @author Namespace Stedd
 */
public enum CryptoMethod {

    /**
     * Метод DES или 3DES.
     */
    DES((byte) 0x00, (byte) 0x00, (byte) 0x00),

    /**
     * Аутентификация с помощью 3DES.
     */
    TripleDES((byte) 0x01, (byte) 0x00, (byte) 0x00),

    /**
     * Метод 3K3DES.
     */
    TripleK3DES((byte) 0x02, (byte) 0x01, (byte) 0x01),

    /**
     * Метод AES.
     */
    AES((byte) 0x03, (byte) 0x02, (byte) 0x02),

    ;

    /**
     * Код метода шифрования при аутентификации.
     */
    private final byte authenticationCode;

    /**
     * Код метода шифрования при транзакциях.
     */
    private final byte transactionCode;

    /**
     * Код метода шифрования для типа ключа.
     */
    private final byte keyTypeCode;

    /**
     * Создание метода шифрования.
     * @author Namespace Stedd
     * @param authenticationCode код метода шифрования при аутентификации
     * @param transactionCode код метода шифрования при транзакциях
     * @param keyTypeCode код метода шифрования для типа ключа
     */
    CryptoMethod(byte authenticationCode, byte transactionCode, byte keyTypeCode) {
        this.authenticationCode = authenticationCode;
        this.transactionCode = transactionCode;
        this.keyTypeCode = keyTypeCode;
    }

    /**
     * Получение кода метода шифрования при аутентификации.
     * @author Namespace Stedd
     * @return код метода шифрования при аутентификации
     */
    public byte getAuthenticationCode() {
        return this.authenticationCode;
    }

    /**
     * Получение кода метода шифрования при транзакциях.
     * @author Namespace Stedd
     * @return код метода шифрования при транзакциях
     */
    public byte getTransactionCode() {
        return this.transactionCode;
    }

    /**
     * Получение кода метода шифрования для типа ключа.
     * @author Namespace Stedd
     * @return код метода шифрования для типа ключа
     */
    public byte getKeyTypeCode() {
        return this.keyTypeCode;
    }

}
