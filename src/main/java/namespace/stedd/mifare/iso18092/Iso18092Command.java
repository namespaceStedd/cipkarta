package namespace.stedd.mifare.iso18092;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по управлению устройствами и метками стандарта ISO 18092.
 * @author Namespace Stedd
 */
public enum Iso18092Command implements MifareCmd {

    /**
     * Активация устройства ISO18092.
     */
    NFC663ActivateCard(0x11, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Отмена выбора ISO18092.
     */
    NFC663Deselect(0x12, 1),

    /**
     * Обмен ISO18092.
     */
    NFC663Exchange(0x13, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Проверка присутствия ISO18092.
     */
    NFC663PresenceCheck(0x1f, 1),

    /**
     * Чтение заданного количества байт из указанного адреса EEPROM.
     */
    NFC663E2Read(0x23, 1, DataInfo.ofDynamic(2, 0)),

    /**
     * Запись одного байта данных в указанный адрес EEPROM.
     */
    NFC663E2Write(0x24, 1),

    /**
     * Чтение серийного номера (NFCID3).
     */
    NFC663GetSerialNo(0x28, 11),

    /**
     * Запись нескольких байт данных в указанную страницу EEPROM.
     */
    NFC663E2WritePage(0x2a, 1),

    /**
     * Запрос атрибутов ISO18092.
     */
    NFC663AttributeRequest(0x33, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Выбор параметров ISO18092.
     */
    NFC663ParameterSelect(0x34, 1),

    /**
     * Сброс протокола ISO18092.
     */
    NFC663ResetProtocol(0x40, 1),

    /**
     * Установка конфигурации.
     */
    NFC663SetConfig(0x41, 1),

    /**
     * Чтение конфигурации.
     */
    NFC663GetConfig(0x42, 3),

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
     * Создание команды по управлению устройствами и метками стандарта ISO 18092.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    Iso18092Command(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по управлению устройствами и метками стандарта ISO 18092.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    Iso18092Command(int address, int responseDataLength, DataInfo dataInfo) {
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
