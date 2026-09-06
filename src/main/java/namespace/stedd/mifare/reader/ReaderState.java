package namespace.stedd.mifare.reader;

import namespace.stedd.mifare.type.EmFieldMode;

/**
 * Состояние считывателя.
 * @author Namespace Stedd
 */
public class ReaderState {

    /**
     * Микросхема-считыватель включена.
     */
    private final boolean readerOn;

    /**
     * Электромагнитное поле включено.
     */
    private final boolean emFieldOn;

    /**
     * Считыватель поддерживает режимы ICODE.
     */
    private final boolean icodeSupporting;

    /**
     * Считыватель поддерживает режимы 14443-B.
     */
    private final boolean iso14443BSupporting;

    /**
     * Текущий режим электромагнитного поля.
     */
    private final EmFieldMode emFieldMode;

    /**
     * Текущая скорость приёма в режимах ISO 14443
     * (поток данных от карты к считывателю)
     * в кбод.
     */
    private final short receivingSpeed;

    /**
     * Текущая скорость передачи в режимах ISO 14443
     * (поток данных от считывателя к карте)
     * в кбод.
     */
    private final short sendingSpeed;

    /**
     * Создание состояния считывателя.
     * @author Namespace Stedd
     * @param state побитовое состояние считывателя
     */
    public ReaderState(short state) {

        // Получение скорости передачи данных
        this.sendingSpeed = EmFieldMode.Speed.getSpeed(state & 0b11);
        state = (short) (state >> 2);

        // Получение скорости получения данных
        this.receivingSpeed = EmFieldMode.Speed.getSpeed(state & 0b11);
        state = (short) (state >> 2);

        // Получение текущего режима электромагнитного поля
        this.emFieldMode = EmFieldMode.of(state & 0b111);
        state = (short) (state >> 3);

        // Преодоление резерва
        state = (short) (state >> 5);

        // Получение статуса поддержки режима 14443-B
        this.iso14443BSupporting = (state & 0b1) == 1;
        state = (short) (state >> 1);

        // Получение статуса поддержки режима ICODE
        this.icodeSupporting = (state & 0b1) == 1;
        state = (short) (state >> 1);

        // Получение статуса включенности электромагнитного поля
        this.emFieldOn = (state & 0b1) == 1;
        state = (short) (state >> 1);

        // Получение статуса включенности микросхемы считывателя
        this.readerOn = (state & 0b1) == 1;
        state = (short) (state >> 1);

    }

    /**
     * Создание состояния считывателя.
     * @author Namespace Stedd
     * @param state побитовое состояние считывателя
     * @return состояние считывателя
     */
    public static ReaderState create(short state) {
        return new ReaderState(state);
    }

    /**
     * Получение статуса включенности микросхемы считывателя.
     * @author Namespace Stedd
     * @return статус включенности микросхемы считывателя
     */
    public boolean isReaderOn() {
        return this.readerOn;
    }

    /**
     * Получение статуса включенности электромагнитного поля.
     * @author Namespace Stedd
     * @return статус включенности электромагнитного поля
     */
    public boolean isEmFieldOn() {
        return this.emFieldOn;
    }

    /**
     * Получение статуса поддержки режима ICODE.
     * @author Namespace Stedd
     * @return статус поддержки режима ICODE
     */
    public boolean isIcodeSupporting() {
        return this.icodeSupporting;
    }

    /**
     * Получение статуса поддержки режима 14443-B.
     * @author Namespace Stedd
     * @return статус поддержки режима 14443-B
     */
    public boolean isIso14443BSupporting() {
        return this.iso14443BSupporting;
    }

    /**
     * Получение текущего режима электромагнитного поля.
     * @author Namespace Stedd
     * @return текущий режим электромагнитного поля
     */
    public EmFieldMode getEmFieldMode() {
        return this.emFieldMode;
    }

    /**
     * Получение скорости получения данных.
     * @author Namespace Stedd
     * @return скорость получения данных
     */
    public short getReceivingSpeed() {
        return this.receivingSpeed;
    }

    /**
     * Получение скорости передачи данных.
     * @author Namespace Stedd
     * @return скорость передачи данных
     */
    public short getSendingSpeed() {
        return this.sendingSpeed;
    }

    /**
     * Преобразование состояния считывателя в строку.
     * @author Namespace Stedd
     * @return строчное состояние считывателя
     */
    @Override
    public String toString() {
        return "Состояние считывателя:" +
                "\n · Микросхема-считыватель: " + (this.readerOn ? "включена" : "выключена") +
                "\n · Электромагнитное поле: " + (this.emFieldOn ? "включено" : "выключено") +
                "\n · Поддержка режима ICODE: " + (this.icodeSupporting ? "да" : "нет") +
                "\n · Поддержка режима 14443-B: " + (this.iso14443BSupporting ? "да" : "нет") +
                "\n · Текущий режим электромагнитного поля: " + this.emFieldMode +
                "\n · Текущая скорость приёма в режимах ISO 14443: " + this.receivingSpeed +
                "\n · Текущая скорость передачи в режимах ISO 14443: " + this.sendingSpeed +
                "\n";
    }

}
