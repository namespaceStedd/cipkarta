package namespace.stedd.mifare.ultralight;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по обмену данными с картой Mifare UltraLight EV1.
 * @author Namespace Stedd
 */
public enum MifareUltraLightEv1Command implements MifareCmd {

    /**
     * Верификация пароля.
     */
    MifareUltralightEV1AuthenticatePassword(0xc41b, 3),

    /**
     * Чтение четырёх страниц.
     */
    MifareUltralightEV1Read(0xc430, 17),

    /**
     * Прочитать значение счётчика.
     */
    MifareUltralightEV1ReadCounter(0xc439, 4),

    /**
     * Чтение диапазона страниц.
     */
    MifareUltralightEV1ReadFast(0xc43a, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Прочитать подпись ECC.
     */
    MifareUltralightEV1ReadSignature(0xc43c, 33),

    /**
     * Проверка события разрыва (Check if a tearing event).
     */
    MifareUltralightEV1CheckTearingEvent(0xc43e, 2),

    /**
     * Заключительный запрос поддержки виртуальных карт.
     */
    MifareUltralightEV1VirtualCardSupportLast(0xc44b, 2),

    /**
     * Чтение версии карты.
     */
    MifareUltralightEV1GetVersion(0xc460, 9),

    /**
     * Запись страницы.
     */
    MifareUltralightEV1Write(0xc4a2, 1),

    /**
     * Увеличить значение счётчика.
     */
    MifareUltralightEV1IncrementCounter(0xc4a5, 1),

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
     * Создание команды по обмену данными с картой Mifare UltraLight EV1.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    MifareUltraLightEv1Command(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по обмену данными с картой Mifare UltraLight EV1.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    MifareUltraLightEv1Command(int address, int responseDataLength, DataInfo dataInfo) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = dataInfo;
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
