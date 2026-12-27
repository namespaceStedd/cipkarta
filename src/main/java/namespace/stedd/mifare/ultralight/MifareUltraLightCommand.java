package namespace.stedd.mifare.ultralight;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по обмену данными с картой Mifare UltraLight (С).
 * @author Namespace Stedd
 */
public enum MifareUltraLightCommand implements MifareCmd {

    /**
     * Чтение четырёх страниц.
     */
    MifareUltralightRead(0x19, 17),

    /**
     * Запись страницы.
     */
    MifareUltralightWrite(0x1e, 1),

    /**
     * Чтение одной страницы (устарела).
     */
    @Deprecated
    MifareUltralightOnePageRead(0x25, 5),

    /**
     * Запись ключа аутентификации.
     */
    MifareUltralightCWriteKey(0x2c, 1),

    /**
     * Аутентификация карты.
     */
    MifareUltralightCAuthenticate(0x2d, 1),

    ;

    /**
     * Адрес регистра команды.
     */
    private final byte[] address;

    /**
     * Получаемое количество байт полезной нагрузки.
     */
    private final int responseDataLength;

    /**
     * Информация о данных ответа.
     */
    private final DataInfo dataInfo;

    /**
     * Создание команды по обмену данными с картой Mifare UltraLight (С).
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    MifareUltraLightCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    @Override
    public AnswerType getAnswerType() {
        return this.dataInfo.getType();
    }

    /**
     * Получение адреса регистра команды.
     * @author Namespace Stedd
     * @return адрес регистра команды
     */
    @Override
    public byte[] getAddress() {
        return this.address;
    }

    /**
     * Получение получаемого количества байт полезной нагрузки.
     * @author Namespace Stedd
     * @return получаемое количество байт полезной нагрузки
     */
    @Override
    public int getResponseDataLength() {
        return this.responseDataLength;
    }

    /**
     * Получение информации о данных ответа.
     * @author Namespace Stedd
     * @return информация о данных ответа
     */
    @Override
    public DataInfo getDataInfo() {
        return this.dataInfo;
    }

}
