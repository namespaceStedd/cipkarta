package namespace.stedd.mifare.iso7816;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по обмену данными с SAM-модулем и с контактными картами стандарта ISO7816.
 * @author Namespace Stedd
 */
public enum SamIso7816Command implements MifareCmd {

    /**
     * Halt для карты ISO14443A через SAM.
     */
    SAMHaltA(0x5850, 1, DataInfo.ofDynamic(2, 0)),

    /**
     * Запросить текущее состояние холдеров.
     */
    @Notify("Работает только для считывателей с детектором контакта - c холдерами на отдельной плате!!!")
    ISO7816GetHoldersInfo(0xb1, 5, DataInfo.ofDynamic(2, 0)),

    /**
     * Смена рабочего SAM-модуля / Смена рабочей контактной карты.
     */
    SAMSetCurrentHolder(0xb2, 1, DataInfo.ofDynamic(2, 2)),

    /**
     * Получение номера рабочего SAM-модуля / Получение номера рабочей контактной карты.
     */
    SAMGetCurrentHolder(0xb4, 2, DataInfo.ofDynamic(2, 0)),

    /**
     * Выполнение команды в формате APDU.
     */
    SAMAPDU(0xb6, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Выполнение сброса (рестарт) SAM / Выполнение сброса (рестарт) контактной карты.
     */
    SAMResetKillAuth(0xba, 1, DataInfo.ofDynamic(2, 0)),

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
     * Создание команды по обмену данными с SAM-модулем и с контактными картами стандарта ISO7816.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    SamIso7816Command(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по обмену данными с SAM-модулем и с контактными картами стандарта ISO7816.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo информация о данных ответа
     */
    SamIso7816Command(int address, int responseDataLength, DataInfo dataInfo) {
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
        // OLDTODO: ГРЯЗЬ return this.dataInfo;
    }

}
