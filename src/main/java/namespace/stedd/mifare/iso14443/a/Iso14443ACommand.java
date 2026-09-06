package namespace.stedd.mifare.iso14443.a;

import namespace.stedd.mifare.MifareCmd;

import static namespace.stedd.mifare.MifareCmd.AnswerType.*;

/**
 * Перечисление команд по управлению картами типа A стандарта ISO 14443.
 * @author Namespace Stedd
 */
public enum Iso14443ACommand implements MifareCmd {

    /**
     * Перевод активной карты типа A в состояние Halt.
     */
    HaltA(1, NOT_DYNAMIC, StaticLength, (byte) 0x1d),

    /**
     * Активировать режим T=CL:
     * получение доступных скоростей и установка скорости работы с картой.
     */
    ISO14443A4Activate(3, DynamicDataInfo.of(2, 2), DynamicLength, (byte) 0x2b),

    /**
     * Вход в режим T=CL и чтение информации ATS из карты.
     */
    ISO14443A4RATS(3, DynamicDataInfo.of(2, 2), DynamicLength, (byte) 0x35),

    /**
     * Установка протокола и параметров работы с картой по протоколу T=CL.
     */
    ISO14443A4PPS(1, NOT_DYNAMIC, StaticLength, (byte) 0x36),

    /**
     * Активация карты типа A, находящейся в состоянии Idle.
     */
    ActivateIdleA(5, DynamicDataInfo.of(5, 1), DynamicLength, (byte) 0x43),

    /**
     * Активация карты типа A, находящейся в состоянии Halt.
     */
    ActivateWakeupA(4, NOT_DYNAMIC, StaticLength, (byte) 0x44),

    ;

    /**
     * Адрес регистра команды.
     */
    private final byte[] address;

    /**
     * Тип ответа.
     */
    private final AnswerType type;

    /**
     * Получаемое количество байт полезной нагрузки.
     */
    private final int responseDataLength;

    /**
     * Информация о динамических данных.
     */
    private final DynamicDataInfo dynamicDataInfo;

    /**
     * Создание команды по управлению картами типа A стандарта ISO 14443.
     * @author Namespace Stedd
     * @param responseDataLength получаемое количество байт полезной нагрузки
     * @param dynamicDataInfo информация о динамических данных
     * @param type тип ответа
     * @param address адрес регистра команды
     */
    Iso14443ACommand(int responseDataLength, DynamicDataInfo dynamicDataInfo, AnswerType type, byte... address) {
        this.address = address;
        this.type = type;
        this.responseDataLength = responseDataLength;
        this.dynamicDataInfo = dynamicDataInfo;
    }

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    @Override
    public AnswerType getAnswerType() {
        return this.type;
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
     * Получение информации о динамических данных.
     * @author Namespace Stedd
     * @return информация о динамических данных
     */
    @Override
    public DynamicDataInfo getDynamicDataInfo() {
        return this.dynamicDataInfo;
    }

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    @Override
    public boolean isAnswerCorrect(byte... response) {
        return MifareCmd.isAnswerCorrect(this, response);
    }

}
