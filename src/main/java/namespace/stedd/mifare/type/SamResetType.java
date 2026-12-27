package namespace.stedd.mifare.type;

/**
 * Тип сброса при работе с SAM-модулем.
 * @author Namespace Stedd
 */
public enum SamResetType {

    /**
     * Мягкий сброс аутентификации всего модуля.
     */
    SoftModule((byte) 0x00),

    /**
     * Мягкий сброс аутентификации карты и активации OfflineChange или Offline Crypto ключей.
     */
    SoftOfflineChangeAndCrypto((byte) 0x01),

    /**
     * Холодный сброс модуля.
     */
    Cold((byte) 0x21),

    ;

    /**
     * Код сброса.
     */
    private final byte code;

    /**
     * Создание типа сброса при работе с SAM-модулем.
     * @author Namespace Stedd
     * @param code код сброса
     */
    SamResetType(byte code) {
        this.code = code;
    }

    /**
     * Получение кода сброса.
     * @author Namespace Stedd
     * @return код сброса
     */
    public byte getCode() {
        return this.code;
    }

}
