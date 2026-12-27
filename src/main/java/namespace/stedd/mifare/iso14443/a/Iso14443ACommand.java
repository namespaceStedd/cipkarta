package namespace.stedd.mifare.iso14443.a;

import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.MifareCmd;

/**
 * Перечисление команд по управлению картами типа A стандарта ISO 14443.
 * @author Namespace Stedd
 */
public enum Iso14443ACommand implements MifareCmd {

    /**
     * Перевод активной карты типа A в состояние Halt.
     */
    HaltA(0x1d, 1),

    /**
     * Активировать режим T=CL:
     * получение доступных скоростей и установка скорости работы с картой.
     */
    ISO14443A4Activate(0x2b, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Вход в режим T=CL и чтение информации ATS из карты.
     */
    ISO14443A4RATS(0x35, 3, DataInfo.ofDynamic(2, 2)),

    /**
     * Установка протокола и параметров работы с картой по протоколу T=CL.
     */
    ISO14443A4PPS(0x36, 1),

    /**
     * Активация карты типа A, находящейся в состоянии Idle.
     */
    ActivateIdleA(0x43, 5, DataInfo.ofDynamic(5, 1)),

    /**
     * Активация карты типа A, находящейся в состоянии Halt.
     */
    ActivateWakeupA(0x44, 4),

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
     * Создание команды по управлению картами типа A стандарта ISO 14443.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     */
    Iso14443ACommand(int address, int responseDataLength) {
        this.address = ExoNumber.toByteArray(address, true);
        this.responseDataLength = responseDataLength;
        this.dataInfo = DataInfo.ofStatic();
    }

    /**
     * Создание команды по управлению картами типа A стандарта ISO 14443.
     * @author Namespace Stedd
     * @param address адрес регистра команды
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dataInfo данных ответа
     */
    Iso14443ACommand(int address, int responseDataLength, DataInfo dataInfo) {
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
