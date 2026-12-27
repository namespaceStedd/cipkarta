package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по обмену данными с картой Mifare Plus EV1.
 * @author Namespace Stedd
 */
public enum MifarePlusEv1Command implements MifareCmd {

    /**
     * Управление аутентификацией с ключом в команде.
     */
    MifarePlusEV1AuthenticateDirect(0xe82d, 13),

    /**
     * Чтение данных.
     */
    MifarePlusEV1ReadData(0xe830, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Вычитать подпись карты.
     */
    MifarePlusEV1ReadSignature(0xe83c, 57),

    /**
     * Смена типа идентификатора карты Mifare Classic EV1.
     */
    MifarePlusEV1MFPersonalizeUID(0xe840, 1),

    /**
     * Конфигурация карты в SL1.
     */
    MifarePlusEV1SetConfigSL1(0xe844, 1),

    /**
     * Завершающий запрос поддержки виртуальных карт.
     */
    MifarePlusEV1VirtualCardSupportLastISOL3(0xe84b, 2),

    /**
     * Чтение версии карты.
     */
    MifarePlusEV1GetVersion(0xe860, 29),

    /**
     * Управление аутентификацией.
     */
    MifarePlusEV1Authenticate(0xe872, 13),

    /**
     * Аутентификация переключения сектора.
     */
    MifarePlusEV1AuthenticateSectorSwitch(0xe87a, 1),

    /**
     * Выбор карты ISO, внешняя аутентификация.
     */
    MifarePlusEV1ISOSelectExternalAuthenticate(0xe882, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись данных.
     */
    MifarePlusEV1WriteData(0xe8a0, 13),

    /**
     * Выбор карты ISO.
     */
    MifarePlusEV1ISOSelect(0xe8a4, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись данных персонализации в карту.
     */
    MifarePlusEV1WritePerso(0xe8a8, 1),

    /**
     * Персонализация карты.
     */
    MifarePlusEV1CommitPerso(0xe8aa, 1),

    /**
     * Прибавление значения.
     */
    MifarePlusEV1Increment(0xe8b0, 1),

    /**
     * Вычитание значения.
     */
    MifarePlusEV1Decrement(0xe8b2, 1),

    /**
     * Запись данных из буфера переноса в блок.
     */
    MifarePlusEV1Transfer(0xe8b4, 13),

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlusEV1IncrementTransfer(0xe8b6, 13),

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlusEV1DecrementTransfer(0xe8b8, 13),

    /**
     * Запись данных блока значения в буфер переноса.
     */
    MifarePlusEV1Restore(0xe8c2, 1),

    /**
     * Установка идентификатора считывателя.
     */
    MifarePlusEV1CommitReaderID(0xe8c8, 17),

    /**
     * Поиск релейной атаки.
     */
    MifarePlusEV1ProximityCheck(0xe8f2, 1),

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
     * Создание команды по обмену данными с картой Mifare Plus EV1.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    MifarePlusEv1Command(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по обмену данными с картой Mifare Plus EV1.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    MifarePlusEv1Command(int address, int responseDataLength, DataInfo dataInfo) {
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
