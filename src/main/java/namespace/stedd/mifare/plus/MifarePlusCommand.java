package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по обмену данными с картой Mifare Plus.
 * @author Namespace Stedd
 */
public enum MifarePlusCommand implements MifareCmd {

    /**
     * Управление аутентификацией.
     */
    MifarePlusAuthenticate(0xa0, 1),

    /**
     * Прибавление значения.
     */
    MifarePlusIncrement(0xa1b0, 1),

    /**
     * Вычитание значения.
     */
    MifarePlusDecrement(0xa1b2, 1),

    /**
     * Запись данных из буфера переноса в блок.
     */
    MifarePlusTransfer(0xa1b4, 1),

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlusIncrementTransfer(0xa1b6, 1),

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     */
    MifarePlusDecrementTransfer(0xa1b8, 1),

    /**
     * Запись данных блока значения в буфер переноса.
     */
    MifarePlusRestore(0xa1c2, 1),

    /**
     * Начальный и промежуточный запрос поддержки виртуальных карт.
     */
    MifarePlusVirtualCardSupport(0xa200, 1),

    /**
     * Завершающий запрос поддержки виртуальных карт.
     */
    MifarePlusVirtualCardSupportLast(0xa201, 17),

    /**
     * Снятие выбора виртуальной карты.
     */
    MifarePlusVirtualCardDeselect(0xa300, 1),

    /**
     * Выбор виртуальной карты.
     */
    MifarePlusVirtualCardSelect(0xa301, 1),

    /**
     * Чтение данных.
     */
    MifarePlusReadData(0xa4, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись данных.
     */
    MifarePlusWriteData(0xa5, 1),

    /**
     * Чтение нескольких блоков SL2.
     */
    MifarePlusMultiBlockRead(0xa6, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Запись нескольких блоков SL2.
     */
    MifarePlusMultiBlockWrite(0xa7, 1),

    /**
     * Запись данных персонализации в карту.
     */
    MifarePlusWritePersoExplicit(0xa8, 1),

    /**
     * Поиск релейной атаки.
     */
    MifarePlusProximityCheck(0xa9, 1),

    /**
     * Персонализация карты.
     */
    MifarePlusCommitPerso(0xaa, 1),

    /**
     * Управление аутентификацией с ключом в команде.
     */
    MifarePlusAuthenticateDirect(0xe92d, 1),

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
     * Создание команды по обмену данными с картой Mifare Plus.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    MifarePlusCommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по обмену данными с картой Mifare Plus.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    MifarePlusCommand(int address, int responseDataLength, DataInfo dataInfo) {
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
