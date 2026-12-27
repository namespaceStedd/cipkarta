package namespace.stedd.mifare.iso18092;

import namespace.stedd.data.type.ExoNumber;

/**
 * Параметр настроек NFC-карты.
 * @author Namespace Stedd
 */
public enum NfcParameter {

    /**
     * Задать / получить номер пакета.
     */
    PHPAL_I18092MPI_CONFIG_PACKETNO((short) 0x0000),

    /**
     * Задать / получить идентификатор устройства.
     */
    PHPAL_I18092MPI_CONFIG_DID((short) 0x0001),

    /**
     * Задать / получить адрес узла.
     */
    PHPAL_I18092MPI_CONFIG_NAD((short) 0x0002),

    /**
     * Задать / получить время ожидания.
     */
    PHPAL_I18092MPI_CONFIG_WT((short) 0x0003),

    /**
     * Задать / получить длину кадра.
     */
    PHPAL_I18092MPI_CONFIG_FSL((short) 0x0004),

    /**
     * Задать / получить максимальное количество повторных попыток.
     */
    PHPAL_I18092MPI_CONFIG_MAXRETRYCOUNT((short) 0x0005),

    ;

    /**
     * Код параметра настроек.
     */
    private final short code;

    /**
     * Создание параметра настроек NFC-карты.
     * @author Namespace Stedd
     * @param code код параметра настроек
     */
    NfcParameter(short code) {
        this.code = code;
    }

    /**
     * Получение кода параметра настроек.
     * @author Namespace Stedd
     * @return код параметра настроек
     */
    public byte[] getCode() {
        return ExoNumber.toByteArray(this.code);
    }

}
